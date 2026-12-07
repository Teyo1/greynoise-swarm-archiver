/**
 * GreyNoise Swarm — Interesting Hits & Daily Threat Digest v2.1 (v1.1.0 Hardened)
 *
 * Reads the hourly enriched archive and raw coverage baseline (read-only):
 *   GreyNoise Swarm Archive/02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl
 *   GreyNoise Swarm Archive/01_Raw/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl
 *   GreyNoise Swarm Archive/03_Reports/collection_gaps.jsonl
 *
 * Appends high-signal events (excluding benign scanners) to a Google Sheet
 * with spreadsheet formula-injection sanitization:
 *   GreyNoise Swarm Archive/03_Reports/GreyNoise_Interesting_Hits
 *
 * Sends a daily HTML + plain-text digest at ~09:30 (configurable timezone)
 * covering the previous full calendar day (00:00–23:59).
 */

const CONFIG = {
    // 1. EMAIL SETTINGS
    // Set your recipient email address (or leave empty '' to send to the active Google account's email).
    RECIPIENT_EMAIL: 'your.email@example.com',
    // Optional Gmail "+" alias tag for inbox filtering (e.g., 'greynoise'). Leave empty ('') if unused.
    PLUS_ALIAS_TAG: '',
    SENDER_NAME: 'GreyNoise Swarm Report',
    SUBJECT_PREFIX: '[GreyNoise-Swarm]',

    // 2. ARCHIVE & INTERESTING HITS SHEET LOCATIONS IN GOOGLE DRIVE
    ROOT_FOLDER_NAME: 'GreyNoise Swarm Archive',
    RAW_FOLDER_NAME: '01_Raw',
    ENRICHED_FOLDER_NAME: '02_Enriched',
    REPORTS_FOLDER_NAME: '03_Reports',
    GAPS_LOG_FILENAME: 'collection_gaps.jsonl',
    INTERESTING_SHEET_NAME: 'GreyNoise_Interesting_Hits',
    INTERESTING_TAB_NAME: 'Interesting',
    MAX_SHEET_ROWS: 100000, // 20 columns x 100,000 rows = 2M cells (safely below Google Sheets' 10M cell limit)

    // 3. TIMEZONE & DAILY SCHEDULE
    TIMEZONE: 'Europe/Helsinki', // e.g., 'UTC', 'America/New_York', 'Europe/Helsinki'
    SEND_HOUR: 9,
    SEND_MINUTE: 30, // Google Apps Script executes within ±15 min (approx. 09:15–09:45)

    // 4. SIGNAL TRIAGE FILTER
    // All CVEs, non-benign HTTP requests, malicious sessions, and suspicious+payload sessions are included.
    INCLUDE_MALICIOUS_WITHOUT_PAYLOAD: true,
    INCLUDE_ALL_SUSPICIOUS: false, // false = only suspicious sessions with HTTP or payload (reduces port-scan noise)

    // 5. DIGEST LIMITS
    TOP_LIST_LIMIT: 10,
    MAX_TABLE_ROWS: 100,
    SEND_WHEN_EMPTY: true,

    // Tightened persona-specific HTTP keywords (prevents false positives on generic scanner paths)
    FUXA_KEYWORDS: [
        'fuxa', '/api/runscript', '/api/project', '/api/device', '/api/settings', '/api/upload', 'runscript'
    ]
};

const INTERESTING_HEADERS = [
    'Timestamp (Local)',
    'Event ID',
    'Reason',
    'Priority',
    'Source IP',
    'Dest Port',
    'Country',
    'ASN / Org',
    'Classification',
    'Actors',
    'Tags',
    'CVEs',
    'HTTP Request',
    'User-Agent',
    'JA4T',
    'Protocols',
    'Data Bytes',
    'Flags (Bot/VPN/Tor)',
    'rDNS',
    'Timestamp (UTC)'
];

const NUMERIC_INTERESTING_HEADERS = {
    'Priority': true,
    'Data Bytes': true
};

// ============================================================================
// MAIN ENTRY POINTS (selectable from the Apps Script toolbar dropdown)
// ============================================================================

/**
 * 1. TEST RUN: Appends interesting hits from the last 24 hours to the sheet
 * and immediately sends a test daily digest email.
 */
function testDailyDigestLast24h() {
    const endMs = Date.now();
    const startMs = endMs - 24 * 3600000;
    const label = 'Last 24h (' +
        Utilities.formatDate(new Date(startMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm') +
        ' – ' +
        Utilities.formatDate(new Date(endMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm') +
        ')';

    runDigestAndSheetForRange_(startMs, endMs, label, true);
}

/**
 * 2. DAILY SCHEDULED FUNCTION:
 * Appends interesting hits from the previous full calendar day (00:00–23:59)
 * to the sheet and sends the daily digest email.
 */
function sendYesterdayDigest() {
    const bounds = getYesterdayBoundsInTimezone_(CONFIG.TIMEZONE);
    runDigestAndSheetForRange_(bounds.startMs, bounds.endMs, bounds.dateLabel, false);
}

/**
 * 3. INSTALL TRIGGER: Schedules the sheet update and daily digest every morning at ~09:30.
 */
function installDigestTrigger() {
    removeDigestTrigger();

    ScriptApp.newTrigger('sendYesterdayDigest')
        .timeBased()
        .inTimezone(CONFIG.TIMEZONE)
        .everyDays(1)
        .atHour(CONFIG.SEND_HOUR)
        .nearMinute(CONFIG.SEND_MINUTE)
        .create();

    Logger.log(
        'Daily digest trigger installed: runs daily at ~' +
        pad2_(CONFIG.SEND_HOUR) + ':' + pad2_(CONFIG.SEND_MINUTE) +
        ' (' + CONFIG.TIMEZONE + ').'
    );
}

/**
 * 4. REMOVE TRIGGER: Deletes all scheduled triggers for this standalone project.
 */
function removeDigestTrigger() {
    const triggers = ScriptApp.getProjectTriggers();
    for (let i = 0; i < triggers.length; i++) {
        ScriptApp.deleteTrigger(triggers[i]);
    }
    Logger.log('Daily digest triggers removed.');
}

// ============================================================================
// CORE LOGIC: READ ARCHIVE, CHECK COVERAGE, UPDATE SHEET & SEND DIGEST EMAIL
// ============================================================================

function runDigestAndSheetForRange_(startMs, endMs, periodLabel, isTest) {
    const folderCache = {};
    const recipient = resolveRecipientEmail_();
    const result = collectDigestAndInteresting_(startMs, endMs, folderCache);

    // Append newly discovered interesting hits to GreyNoise_Interesting_Hits
    const sheetInfo = syncInterestingToSheet_(result.interestingEvents, folderCache);

    if (result.totalSessions === 0 && result.rawSessionsCount === 0 && result.collectionGaps.length === 0 && !CONFIG.SEND_WHEN_EMPTY) {
        Logger.log('Daily digest (' + periodLabel + '): 0 sessions, email skipped.');
        return;
    }

    const subject = CONFIG.SUBJECT_PREFIX +
        (isTest ? ' [TEST]' : '') +
        ' Daily Digest ' + periodLabel +
        ' | Interesting: ' + result.interestingEvents.length +
        (result.cveEventsCount > 0 ? ' | CVE: ' + result.cveEventsCount : '') +
        (result.interestingHttpCount > 0 ? ' | HTTP: ' + result.interestingHttpCount : '') +
        (result.collectionGaps.length > 0 ? ' | GAPS: ' + result.collectionGaps.length : '') +
        ' (total ' + result.totalSessions + ')';

    const htmlBody = buildHtmlEmail_(result, sheetInfo, periodLabel, startMs, endMs, isTest);
    const plainBody = buildPlainTextEmail_(result, sheetInfo, periodLabel, startMs, endMs, isTest);

    MailApp.sendEmail({
        to: recipient,
        subject: subject,
        name: CONFIG.SENDER_NAME,
        body: plainBody,
        htmlBody: htmlBody
    });

    Logger.log(
        'Daily digest sent -> ' + recipient +
        ' | Period: ' + periodLabel +
        ' | Enriched files read: ' + result.filesRead +
        ' | Raw files read: ' + result.rawFilesRead +
        ' | Enriched / Raw: ' + result.totalSessions + ' / ' + result.rawSessionsCount +
        ' (' + result.coveragePercent + '%)' +
        ' | Gaps: ' + result.collectionGaps.length +
        ' | Interesting hits: ' + result.interestingEvents.length +
        ' | New sheet rows added: ' + sheetInfo.addedCount +
        ' | Notable groups in email: ' + result.topHits.length +
        ' | Remaining MailApp quota: ' + MailApp.getRemainingDailyQuota()
    );
}

function collectDigestAndInteresting_(startMs, endMs, folderCache) {
    const cache = folderCache || {};
    const rootFolder = findFolderByName_(null, CONFIG.ROOT_FOLDER_NAME, cache);
    if (!rootFolder) {
        throw new Error('Folder "' + CONFIG.ROOT_FOLDER_NAME + '" was not found in Google Drive.');
    }

    const enrichedFolder = findFolderByName_(rootFolder, CONFIG.ENRICHED_FOLDER_NAME, cache);
    if (!enrichedFolder) {
        throw new Error('Subfolder "' + CONFIG.ENRICHED_FOLDER_NAME + '" was not found.');
    }

    const rawFolder = findFolderByName_(rootFolder, CONFIG.RAW_FOLDER_NAME, cache);
    const reportsFolder = findFolderByName_(rootFolder, CONFIG.REPORTS_FOLDER_NAME, cache);

    const hourKeys = listUtcHourKeysInRange_(startMs, endMs);
    const seenEventIds = {};
    const uniqueIps = {};
    const interestingUniqueIps = {};

    const classCounts = {};
    const countryCounts = {};
    const asnCounts = {};
    const tagCounts = {};
    const cveCounts = {};
    const actorCounts = {};
    const portCounts = {};
    const profileCounts = {};
    const reasonCounts = {};

    const interestingEvents = [];
    const hitGroups = {};

    let filesRead = 0;
    let totalSessions = 0;
    let payloadEventsCount = 0;
    let httpEventsCount = 0;
    let interestingHttpCount = 0;
    let cveEventsCount = 0;
    let taggedEventsCount = 0;
    let botCount = 0;
    let vpnCount = 0;
    let torCount = 0;

    for (let h = 0; h < hourKeys.length; h++) {
        const file = findHourlyJsonlFile_(enrichedFolder, hourKeys[h], cache);
        if (!file) continue;

        filesRead++;
        const text = file.getBlob().getDataAsString('UTF-8');
        const lines = text.split('\n');

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i].trim();
            if (!line) continue;

            let rec;
            try {
                rec = JSON.parse(line);
            } catch (e) {
                continue;
            }

            const meta = rec.event_meta || {};
            const eventId = meta.event_id ? String(meta.event_id).trim() : '';
            if (eventId && seenEventIds[eventId]) continue;

            const tsMs = parseTimestampMs_(meta.timestamp_utc || meta.first_packet_utc || meta.timestamp_raw);
            if (tsMs === null || tsMs < startMs || tsMs >= endMs) {
                continue;
            }

            if (eventId) seenEventIds[eventId] = true;
            totalSessions++;

            const sp = rec.sensor_persona || {};
            const flow = rec.network_flow || {};
            const fp = rec.tcp_fingerprint || {};
            const intel = rec.source_intel || {};
            const gn = rec.greynoise_enrichment || {};
            const tc = rec.tags_classification || {};
            const app = rec.application_payload || {};
            const http = app.http || {};

            const srcIp = flow.src_ip ? String(flow.src_ip) : '';
            if (srcIp) uniqueIps[srcIp] = true;

            const classification = gn.classification ? String(gn.classification).toLowerCase() : 'unknown';
            incrementMap_(classCounts, classification);

            const profileName = sp.profile_name ? String(sp.profile_name) : '(no profile)';
            incrementMap_(profileCounts, profileName);

            const country = intel.country_code || intel.country || 'Unknown';
            incrementMap_(countryCounts, country);

            const asnLabel = [intel.asn, intel.org].filter(Boolean).join(' – ') || 'Unknown';
            incrementMap_(asnCounts, asnLabel);

            const dstPort = (flow.dst_port !== null && flow.dst_port !== undefined && flow.dst_port !== '')
                ? String(flow.dst_port)
                : '';
            if (dstPort) incrementMap_(portCounts, dstPort);

            if (intel.is_bot) botCount++;
            if (intel.is_vpn) vpnCount++;
            if (intel.is_tor) torCount++;

            const tags = uniqueSortedStrings_(tc.tags);
            const cves = uniqueSortedStrings_(tc.cves);
            const actors = uniqueSortedStrings_(tc.actors);

            for (let t = 0; t < tags.length; t++) incrementMap_(tagCounts, tags[t]);
            for (let c = 0; c < cves.length; c++) incrementMap_(cveCounts, cves[c]);
            for (let a = 0; a < actors.length; a++) incrementMap_(actorCounts, actors[a]);

            if (tags.length > 0) taggedEventsCount++;
            if (cves.length > 0) cveEventsCount++;

            const dataBytes = Number(flow.tot_data_bytes) || 0;
            const hasPayload = Boolean(flow.has_payload) || dataBytes > 0;
            if (hasPayload) payloadEventsCount++;

            const httpMethod = http.method ? String(http.method).trim() : '';
            const httpUri = http.uri ? String(http.uri).trim() : (http.path ? String(http.path).trim() : '');
            const httpSummary = [httpMethod, httpUri].filter(Boolean).join(' ');
            if (httpSummary) httpEventsCount++;

            // Evaluate whether this session qualifies as an actionable hit (benign scanners are excluded)
            const hitClass = classifyInterestingEvent_(classification, cves, httpSummary, httpMethod, hasPayload);
            if (!hitClass) {
                continue;
            }

            if (srcIp) interestingUniqueIps[srcIp] = true;
            if (httpSummary) interestingHttpCount++;
            incrementMap_(reasonCounts, hitClass.reason);

            const tagsStr = tags.join(', ');
            const cvesStr = cves.join(', ');
            const actorsStr = actors.join(', ');
            const ja4tStr = Array.isArray(fp.ja4t) ? fp.ja4t.join(', ') : '';
            const protocolsStr = Array.isArray(flow.protocols) ? flow.protocols.join(', ') : '';
            const flagsStr = [
                intel.is_bot ? 'BOT' : '',
                intel.is_vpn ? 'VPN' : '',
                intel.is_tor ? 'TOR' : ''
            ].filter(Boolean).join(', ');
            const userAgent = http.user_agent ? String(http.user_agent) : '';
            const rdns = intel.rdns ? String(intel.rdns) : '';
            const tsUtc = meta.timestamp_utc ? String(meta.timestamp_utc) : new Date(tsMs).toISOString();

            interestingEvents.push({
                id: eventId || (tsMs + '_' + srcIp + '_' + dstPort),
                tsMs: tsMs,
                row: [
                    Utilities.formatDate(new Date(tsMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm:ss'),
                    eventId,
                    hitClass.reason,
                    hitClass.priority,
                    srcIp,
                    dstPort,
                    country,
                    asnLabel,
                    classification,
                    actorsStr,
                    tagsStr,
                    cvesStr,
                    httpSummary,
                    userAgent,
                    ja4tStr,
                    protocolsStr,
                    dataBytes,
                    flagsStr,
                    rdns,
                    tsUtc
                ]
            });

            const groupKey = [
                hitClass.reason,
                srcIp,
                dstPort,
                country,
                asnLabel,
                classification,
                tagsStr,
                cvesStr,
                httpSummary
            ].join('|');

            if (!hitGroups[groupKey]) {
                hitGroups[groupKey] = {
                    reason: hitClass.reason,
                    priority: hitClass.priority,
                    count: 1,
                    latestTsMs: tsMs,
                    srcIp: srcIp,
                    dstPort: dstPort,
                    country: country,
                    asn: asnLabel,
                    classification: classification,
                    tags: tagsStr,
                    cves: cvesStr,
                    httpRequest: httpSummary,
                    dataBytes: dataBytes
                };
            } else {
                const g = hitGroups[groupKey];
                g.count++;
                if (tsMs > g.latestTsMs) g.latestTsMs = tsMs;
                if (hitClass.priority > g.priority) {
                    g.priority = hitClass.priority;
                    g.reason = hitClass.reason;
                }
                if (dataBytes > g.dataBytes) g.dataBytes = dataBytes;
            }
        }
    }

    // Raw vs. Enriched coverage check across the same UTC hour range
    const rawCoverage = measureRawCoverage_(rawFolder, hourKeys, startMs, endMs, cache);
    const missingEnrichmentCount = Math.max(0, rawCoverage.rawSessionsCount - totalSessions);
    const coveragePercent = rawCoverage.rawSessionsCount > 0
        ? Math.min(100, Math.round((totalSessions / rawCoverage.rawSessionsCount) * 1000) / 10)
        : 100;

    // Collection gap check from 03_Reports/collection_gaps.jsonl
    const collectionGaps = loadCollectionGapsInRange_(reportsFolder, startMs, endMs);
    let estimatedMissingFromGaps = 0;
    for (let g = 0; g < collectionGaps.length; g++) {
        estimatedMissingFromGaps += Number(collectionGaps[g].estimated_missing) || 0;
    }

    interestingEvents.sort(function(a, b) {
        if (a.tsMs !== b.tsMs) return a.tsMs - b.tsMs;
        return a.id < b.id ? -1 : (a.id > b.id ? 1 : 0);
    });

    const allHitGroups = Object.keys(hitGroups).map(function(k) { return hitGroups[k]; });
    allHitGroups.sort(function(a, b) {
        if (b.priority !== a.priority) return b.priority - a.priority;
        if (b.count !== a.count) return b.count - a.count;
        return b.latestTsMs - a.latestTsMs;
    });

    return {
        filesRead: filesRead,
        rawFilesRead: rawCoverage.rawFilesRead,
        hoursExpected: hourKeys.length,
        totalSessions: totalSessions,
        rawSessionsCount: rawCoverage.rawSessionsCount,
        missingEnrichmentCount: missingEnrichmentCount,
        coveragePercent: coveragePercent,
        collectionGaps: collectionGaps,
        estimatedMissingFromGaps: estimatedMissingFromGaps,
        uniqueIpCount: Object.keys(uniqueIps).length,
        interestingUniqueIpCount: Object.keys(interestingUniqueIps).length,
        payloadEventsCount: payloadEventsCount,
        httpEventsCount: httpEventsCount,
        interestingHttpCount: interestingHttpCount,
        cveEventsCount: cveEventsCount,
        taggedEventsCount: taggedEventsCount,
        botCount: botCount,
        vpnCount: vpnCount,
        torCount: torCount,
        classCounts: classCounts,
        reasonBreakdown: topEntries_(reasonCounts, 10),
        topCountries: topEntries_(countryCounts, CONFIG.TOP_LIST_LIMIT),
        topAsns: topEntries_(asnCounts, CONFIG.TOP_LIST_LIMIT),
        topTags: topEntries_(tagCounts, CONFIG.TOP_LIST_LIMIT),
        topCves: topEntries_(cveCounts, CONFIG.TOP_LIST_LIMIT),
        topActors: topEntries_(actorCounts, CONFIG.TOP_LIST_LIMIT),
        topPorts: topEntries_(portCounts, 8),
        topProfiles: topEntries_(profileCounts, 5),
        interestingEvents: interestingEvents,
        totalNotableGroups: allHitGroups.length,
        topHits: allHitGroups.slice(0, CONFIG.MAX_TABLE_ROWS)
    };
}

function measureRawCoverage_(rawFolder, hourKeys, startMs, endMs, folderCache) {
    if (!rawFolder) {
        return { rawFilesRead: 0, rawSessionsCount: 0 };
    }

    let rawFilesRead = 0;
    let rawSessionsCount = 0;
    const seenRawIds = {};

    for (let h = 0; h < hourKeys.length; h++) {
        const hk = hourKeys[h];
        const file = findHourlyJsonlFile_(rawFolder, hk, folderCache);
        if (!file) continue;

        rawFilesRead++;
        const text = file.getBlob().getDataAsString('UTF-8');
        const lines = text.split('\n');

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i].trim();
            if (!line) continue;

            let rawObj;
            try {
                rawObj = JSON.parse(line);
            } catch (e) {
                continue;
            }

            const tsMs = extractRawTimestampMs_(rawObj);
            if (tsMs === null || tsMs < startMs || tsMs >= endMs) {
                continue;
            }

            const rawId = extractRawEventId_(rawObj);
            if (rawId) {
                if (seenRawIds[rawId]) continue;
                seenRawIds[rawId] = true;
            }
            rawSessionsCount++;
        }
    }

    return {
        rawFilesRead: rawFilesRead,
        rawSessionsCount: rawSessionsCount
    };
}

function loadCollectionGapsInRange_(reportsFolder, startMs, endMs) {
    if (!reportsFolder) return [];
    const fileName = CONFIG.GAPS_LOG_FILENAME || 'collection_gaps.jsonl';
    const fileIter = reportsFolder.getFilesByName(fileName);
    if (!fileIter.hasNext()) return [];

    const text = fileIter.next().getBlob().getDataAsString('UTF-8');
    const lines = text.split('\n');
    const overlapping = [];
    const seenKeys = {};

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line) continue;

        let gap;
        try {
            gap = JSON.parse(line);
        } catch (e) {
            continue;
        }
        if (!gap || !gap.start_utc || !gap.end_utc) continue;

        const gStart = parseTimestampMs_(gap.start_utc);
        const gEnd = parseTimestampMs_(gap.end_utc);
        if (gStart === null || gEnd === null) continue;

        const overlaps = (gStart === gEnd)
            ? (gStart >= startMs && gStart < endMs)
            : (gStart < endMs && gEnd > startMs);
        if (!overlaps) continue;

        const key = gap.start_utc + '|' + gap.end_utc;
        if (seenKeys[key]) continue;
        seenKeys[key] = true;
        overlapping.push(gap);
    }

    overlapping.sort(function(a, b) {
        return a.start_utc < b.start_utc ? -1 : (a.start_utc > b.start_utc ? 1 : 0);
    });

    return overlapping;
}

function classifyInterestingEvent_(classification, cves, httpSummary, httpMethod, hasPayload) {
    // 1. CVE hits always take top priority
    if (cves.length > 0) {
        return { reason: 'CVE', priority: 100 };
    }

    // 2. Drop known benign commercial scanners from actionable hits
    if (classification === 'benign') {
        return null;
    }

    // 3. Non-benign HTTP requests
    if (httpSummary) {
        const lowerHttp = httpSummary.toLowerCase();
        let isFuxaHit = false;
        for (let i = 0; i < CONFIG.FUXA_KEYWORDS.length; i++) {
            if (lowerHttp.indexOf(CONFIG.FUXA_KEYWORDS[i]) !== -1) {
                isFuxaHit = true;
                break;
            }
        }
        if (isFuxaHit) {
            return { reason: 'FUXA-HTTP', priority: 95 };
        }
        const upperMethod = String(httpMethod || '').toUpperCase();
        if (upperMethod === 'POST' || upperMethod === 'PUT' || upperMethod === 'DELETE' || upperMethod === 'PATCH') {
            return { reason: 'HTTP-WRITE', priority: 85 };
        }
        if (classification === 'malicious') {
            return { reason: 'MALICIOUS-HTTP', priority: 80 };
        }
        return { reason: 'HTTP', priority: 70 };
    }

    // 4. Malicious sessions (with or without payload)
    if (classification === 'malicious' && hasPayload) {
        return { reason: 'MALICIOUS-PAYLOAD', priority: 60 };
    }
    if (classification === 'malicious' && CONFIG.INCLUDE_MALICIOUS_WITHOUT_PAYLOAD) {
        return { reason: 'MALICIOUS', priority: 50 };
    }

    // 5. Suspicious sessions (by default only when payload is present)
    if (classification === 'suspicious' && hasPayload) {
        return { reason: 'SUSPICIOUS-PAYLOAD', priority: 40 };
    }
    if (classification === 'suspicious' && CONFIG.INCLUDE_ALL_SUSPICIOUS) {
        return { reason: 'SUSPICIOUS', priority: 30 };
    }

    return null;
}

// ============================================================================
// GOOGLE SHEETS: FORMULA INJECTION DEFENSE & GREYNOISE_INTERESTING_HITS SYNC
// ============================================================================

/**
 * Derives contiguous 1-based text column ranges from headers, excluding numeric columns.
 */
function getTextColumnRuns_(headers, numericHeaderMap) {
    const numericMap = numericHeaderMap || NUMERIC_INTERESTING_HEADERS;
    const runs = [];
    let runStart = null;
    let runLen = 0;

    for (let i = 0; i < headers.length; i++) {
        const isNumeric = Boolean(numericMap[headers[i]]);
        if (!isNumeric) {
            if (runStart === null) {
                runStart = i + 1;
                runLen = 1;
            } else {
                runLen++;
            }
        } else if (runStart !== null) {
            runs.push({ startCol: runStart, numCols: runLen });
            runStart = null;
            runLen = 0;
        }
    }

    if (runStart !== null) {
        runs.push({ startCol: runStart, numCols: runLen });
    }
    return runs;
}

/**
 * Neutralizes spreadsheet formula injection in untrusted string cells.
 * Keeps numbers and booleans intact.
 */
function sanitizeSheetCell_(value) {
    if (value === null || value === undefined) return '';
    if (typeof value === 'number' || typeof value === 'boolean') return value;
    const str = String(value);
    if (/^[\s\u0000-\u001F]*[=+\-@\t\r]/.test(str)) {
        return "'" + str;
    }
    return str;
}

function syncInterestingToSheet_(events, folderCache) {
    const cache = folderCache || {};
    const rootFolder = getOrCreateFolder_(null, CONFIG.ROOT_FOLDER_NAME, cache);
    const reportsFolder = getOrCreateFolder_(rootFolder, CONFIG.REPORTS_FOLDER_NAME, cache);
    const ss = getOrCreateSpreadsheet_(reportsFolder, CONFIG.INTERESTING_SHEET_NAME);
    const sheet = ensureSheetHeaders_(ss, CONFIG.INTERESTING_TAB_NAME, INTERESTING_HEADERS);

    const url = ss.getUrl();
    const currentRows = Math.max(0, sheet.getLastRow() - 1);

    if (!events || events.length === 0) {
        return { url: url, addedCount: 0, totalRows: currentRows, capped: false };
    }

    if (currentRows >= CONFIG.MAX_SHEET_ROWS) {
        Logger.log(CONFIG.INTERESTING_SHEET_NAME + ' reached the row limit (' + CONFIG.MAX_SHEET_ROWS + ').');
        return { url: url, addedCount: 0, totalRows: currentRows, capped: true };
    }

    const existingIds = getExistingSheetIds_(sheet);
    const rowsToAppend = [];
    const seenBatch = {};

    for (let i = 0; i < events.length; i++) {
        const ev = events[i];
        if (!ev || !ev.id || existingIds[ev.id] || seenBatch[ev.id]) {
            continue;
        }
        if (currentRows + rowsToAppend.length >= CONFIG.MAX_SHEET_ROWS) {
            break;
        }
        seenBatch[ev.id] = true;
        rowsToAppend.push(ev.row);
    }

    if (rowsToAppend.length > 0) {
        const sanitizedRows = rowsToAppend.map(function(row) {
            return row.map(sanitizeSheetCell_);
        });
        const startRow = sheet.getLastRow() + 1;
        const numRows = sanitizedRows.length;

        // Defense-in-depth: dynamically enforce plain-text format (@) on all non-numeric columns
        const textRuns = getTextColumnRuns_(INTERESTING_HEADERS, NUMERIC_INTERESTING_HEADERS);
        for (let r = 0; r < textRuns.length; r++) {
            sheet.getRange(startRow, textRuns[r].startCol, numRows, textRuns[r].numCols).setNumberFormat('@');
        }

        sheet.getRange(startRow, 1, numRows, INTERESTING_HEADERS.length).setValues(sanitizedRows);
    }

    return {
        url: url,
        addedCount: rowsToAppend.length,
        totalRows: currentRows + rowsToAppend.length,
        capped: (currentRows + rowsToAppend.length) >= CONFIG.MAX_SHEET_ROWS
    };
}

function folderCacheKey_(parentFolder, name) {
    const parentId = parentFolder
        ? (typeof parentFolder.getId === 'function' ? parentFolder.getId() : 'parent')
        : 'ROOT';
    return parentId + '/' + name;
}

function findFolderByName_(parentFolder, name, folderCache) {
    const cacheKey = folderCache ? folderCacheKey_(parentFolder, name) : '';
    if (folderCache && folderCache[cacheKey]) {
        return folderCache[cacheKey];
    }

    const iter = parentFolder ? parentFolder.getFoldersByName(name) : DriveApp.getFoldersByName(name);
    if (!iter.hasNext()) {
        return null;
    }

    const folder = iter.next();
    if (folderCache && folder) {
        folderCache[cacheKey] = folder;
    }
    return folder;
}

function getOrCreateFolder_(parentFolder, name, folderCache) {
    const existing = findFolderByName_(parentFolder, name, folderCache);
    if (existing) {
        return existing;
    }

    const created = parentFolder ? parentFolder.createFolder(name) : DriveApp.createFolder(name);
    if (folderCache && created) {
        folderCache[folderCacheKey_(parentFolder, name)] = created;
    }
    return created;
}

function getOrCreateSpreadsheet_(folder, name) {
    const iter = folder.getFilesByName(name);
    if (iter.hasNext()) {
        return SpreadsheetApp.openById(iter.next().getId());
    }
    const ss = SpreadsheetApp.create(name);
    DriveApp.getFileById(ss.getId()).moveTo(folder);
    return ss;
}

function ensureSheetHeaders_(ss, tabName, headers) {
    let sheet = ss.getSheetByName(tabName);
    if (!sheet) {
        sheet = ss.getSheets()[0];
        sheet.setName(tabName);
    }
    if (sheet.getLastRow() === 0) {
        sheet.getRange(1, 1, 1, headers.length).setValues([headers]);
        sheet.setFrozenRows(1);
        sheet.getRange(1, 1, 1, headers.length).setFontWeight('bold');
    }
    return sheet;
}

function getExistingSheetIds_(sheet) {
    const ids = {};
    const lastRow = sheet.getLastRow();
    if (lastRow <= 1) return ids;
    const values = sheet.getRange(2, 2, lastRow - 1, 1).getValues();
    for (let i = 0; i < values.length; i++) {
        if (values[i][0]) {
            ids[String(values[i][0]).trim()] = true;
        }
    }
    return ids;
}

// ============================================================================
// HTML & PLAIN-TEXT EMAIL FORMATTING
// ============================================================================

function buildHtmlEmail_(stats, sheetInfo, periodLabel, startMs, endMs, isTest) {
    const malicious = stats.classCounts.malicious || 0;
    const suspicious = stats.classCounts.suspicious || 0;
    const benign = stats.classCounts.benign || 0;
    const unknown = stats.classCounts.unknown || 0;
    const other = Math.max(0, stats.totalSessions - malicious - suspicious - benign - unknown);

    const rangeText =
        Utilities.formatDate(new Date(startMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm') +
        ' – ' +
        Utilities.formatDate(new Date(endMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm') +
        ' (' + CONFIG.TIMEZONE + ')';

    const reasonSummary = stats.reasonBreakdown.length > 0
        ? stats.reasonBreakdown.map(function(r) { return r.key + ': ' + formatInt_(r.count); }).join(' &nbsp;|&nbsp; ')
        : 'No interesting hits during this period';

    const hasGaps = stats.collectionGaps.length > 0;
    const hasMissingEnrich = stats.missingEnrichmentCount > 0;
    const coverageStyle = hasGaps
        ? 'background:#fef2f2;border:1px solid #fecaca;color:#991b1b;'
        : (hasMissingEnrich
            ? 'background:#fffbeb;border:1px solid #fde68a;color:#92400e;'
            : 'background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;');
    const coverageStatusLabel = hasGaps
        ? 'WARNING: Collection Gaps Detected'
        : (hasMissingEnrich ? 'NOTICE: Pending Enrichment' : 'OK: Lossless Coverage');

    let html = '';
    html += '<div style="font-family:Arial,Helvetica,sans-serif;color:#1f2937;max-width:1150px;margin:0 auto;line-height:1.45;">';
    html += '<div style="background:#111827;color:#f9fafb;padding:18px 22px;border-radius:8px 8px 0 0;">';
    html += '<h2 style="margin:0;font-size:20px;">GreyNoise Swarm — Daily Digest ' + escapeHtml_(periodLabel) + (isTest ? ' (TEST)' : '') + '</h2>';
    html += '<div style="font-size:12px;color:#9ca3af;margin-top:4px;">Window: ' + escapeHtml_(rangeText) +
        ' | Enriched files: ' + stats.filesRead + ' / ' + stats.hoursExpected +
        ' | Raw files: ' + stats.rawFilesRead + ' / ' + stats.hoursExpected + '</div>';
    html += '</div>';

    html += '<div style="border:1px solid #e5e7eb;border-top:none;padding:18px 22px;border-radius:0 0 8px 8px;background:#ffffff;">';

    // KPI cards
    html += '<table style="width:100%;border-collapse:separate;border-spacing:8px;margin:-8px -8px 14px -8px;"><tr>';
    html += kpiCardHtml_('Total Sessions', formatInt_(stats.totalSessions), '#111827');
    html += kpiCardHtml_('Interesting Hits', formatInt_(stats.interestingEvents.length), stats.interestingEvents.length > 0 ? '#b91c1c' : '#374151');
    html += kpiCardHtml_('CVE Hits', formatInt_(stats.cveEventsCount), stats.cveEventsCount > 0 ? '#991b1b' : '#374151');
    html += kpiCardHtml_('Interesting HTTP', formatInt_(stats.interestingHttpCount), '#0f766e');
    html += kpiCardHtml_('Unique IPs (All)', formatInt_(stats.uniqueIpCount), '#1d4ed8');
    html += '</tr></table>';

    // Enrichment Coverage & Collection Gaps banner
    html += '<div style="' + coverageStyle + 'border-radius:6px;padding:10px 14px;margin-bottom:14px;font-size:13px;">';
    html += '<strong>' + escapeHtml_(coverageStatusLabel) + '</strong> &nbsp;|&nbsp; ' +
        '<strong>Enrichment Coverage:</strong> ' + stats.coveragePercent + '% (' +
        formatInt_(stats.totalSessions) + ' enriched / ' + formatInt_(stats.rawSessionsCount) + ' raw' +
        (hasMissingEnrich ? ', <strong>' + formatInt_(stats.missingEnrichmentCount) + ' missing</strong>' : '') + ')' +
        ' &nbsp;|&nbsp; <strong>Collection Gaps:</strong> ' + formatInt_(stats.collectionGaps.length) +
        (hasGaps ? ' (est. ' + formatInt_(stats.estimatedMissingFromGaps) + ' missed sessions)' : '');
    if (hasGaps) {
        html += '<ul style="margin:6px 0 0 18px;padding:0;font-size:12px;">';
        const shownGaps = Math.min(5, stats.collectionGaps.length);
        for (let g = 0; g < shownGaps; g++) {
            const gap = stats.collectionGaps[g];
            html += '<li><code>' + escapeHtml_(gap.start_utc) + ' .. ' + escapeHtml_(gap.end_utc) + '</code> — got ' +
                formatInt_(gap.got_count) + ' / ' + formatInt_(gap.reported_total) +
                ' (' + escapeHtml_(gap.reason || 'split_limit') + ')</li>';
        }
        if (stats.collectionGaps.length > shownGaps) {
            html += '<li>...and ' + formatInt_(stats.collectionGaps.length - shownGaps) + ' more in <code>collection_gaps.jsonl</code></li>';
        }
        html += '</ul>';
    }
    html += '</div>';

    // Link banner to Interesting Hits Google Sheet
    html += '<div style="background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;padding:10px 14px;margin-bottom:14px;font-size:13px;">' +
        '<strong>Interesting Hits Sheet:</strong> ' +
        '<a href="' + escapeHtml_(sheetInfo.url) + '" style="color:#1d4ed8;font-weight:bold;">Open ' + escapeHtml_(CONFIG.INTERESTING_SHEET_NAME) + ' (Google Sheets)</a>' +
        ' &nbsp;|&nbsp; Added now: <strong>' + formatInt_(sheetInfo.addedCount) + '</strong> new rows (' + formatInt_(sheetInfo.totalRows) + ' total rows)' +
        '<div style="font-size:12px;color:#374151;margin-top:4px;"><strong>Breakdown:</strong> ' + reasonSummary + '</div>' +
        '</div>';

    // Overall classification summary (100% of captured traffic, including suspicious count)
    html += '<p style="font-size:13px;color:#374151;margin:0 0 16px 0;">' +
        '<strong>Classifications (100% of traffic):</strong> malicious ' + formatInt_(malicious) +
        ', suspicious ' + formatInt_(suspicious) +
        ', benign ' + formatInt_(benign) +
        ', unknown ' + formatInt_(unknown) +
        (other > 0 ? ', other ' + formatInt_(other) : '') +
        ' &nbsp;|&nbsp; <strong>All HTTP / Payload:</strong> ' + formatInt_(stats.httpEventsCount) + ' / ' + formatInt_(stats.payloadEventsCount) +
        ' &nbsp;|&nbsp; <strong>Flags:</strong> Bot ' + formatInt_(stats.botCount) +
        ', VPN ' + formatInt_(stats.vpnCount) +
        ', Tor ' + formatInt_(stats.torCount) +
        '</p>';

    // Two-column Top-N breakdowns
    html += '<table style="width:100%;border-collapse:collapse;margin-bottom:18px;"><tr>';
    html += '<td style="vertical-align:top;width:50%;padding-right:10px;">';
    html += renderTopListHtml_('Top CVEs', stats.topCves, 'No CVE hits during this period.');
    html += renderTopListHtml_('Top Tags (All)', stats.topTags, 'No tags observed.');
    html += renderTopListHtml_('Actors / Scanners (All)', stats.topActors, 'No named actors observed.');
    html += '</td>';
    html += '<td style="vertical-align:top;width:50%;padding-left:10px;">';
    html += renderTopListHtml_('Top Countries (All)', stats.topCountries, 'No data.');
    html += renderTopListHtml_('Top ASNs / Organizations (All)', stats.topAsns, 'No data.');
    html += renderTopListHtml_('Destination Ports (Top 8)', stats.topPorts, 'No data.');
    html += '</td>';
    html += '</tr></table>';

    // Filtered Interesting Hits table (benign scanners excluded)
    html += '<h3 style="margin:18px 0 8px 0;font-size:15px;color:#111827;border-bottom:2px solid #e5e7eb;padding-bottom:4px;">' +
        'Interesting Hits (benign scanners filtered out) — showing ' +
        stats.topHits.length + ' / ' + stats.totalNotableGroups + ' groups</h3>';

    if (stats.topHits.length === 0) {
        html += '<p style="font-size:13px;color:#6b7280;">No actionable CVE, HTTP, malicious, or suspicious payload hits during this period.</p>';
    } else {
        html += '<table style="width:100%;border-collapse:collapse;font-size:12px;">';
        html += '<thead><tr style="background:#f3f4f6;text-align:left;">' +
            '<th style="padding:7px;border:1px solid #d1d5db;">Timestamp (Local)</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">Reason</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">Source IP</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">Country</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">ASN / Org</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">Classification</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">Tags</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">CVEs</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;">HTTP Request</th>' +
            '<th style="padding:7px;border:1px solid #d1d5db;text-align:right;">Hits</th>' +
            '</tr></thead><tbody>';

        for (let i = 0; i < stats.topHits.length; i++) {
            const h = stats.topHits[i];
            const bg = i % 2 === 0 ? '#ffffff' : '#f9fafb';
            const tsFormatted = Utilities.formatDate(new Date(h.latestTsMs), CONFIG.TIMEZONE, 'MM-dd HH:mm:ss');

            const classBadge = h.classification === 'malicious'
                ? '#fee2e2;color:#991b1b'
                : (h.classification === 'suspicious' ? '#fef3c7;color:#92400e' : '#f3f4f6;color:#374151');

            let reasonBadge = '#374151;color:#ffffff';
            if (h.reason === 'CVE') {
                reasonBadge = '#991b1b;color:#ffffff';
            } else if (h.reason === 'FUXA-HTTP') {
                reasonBadge = '#b45309;color:#ffffff';
            } else if (h.reason.indexOf('HTTP') !== -1) {
                reasonBadge = '#0f766e;color:#ffffff';
            }

            html += '<tr style="background:' + bg + ';">' +
                '<td style="padding:6px;border:1px solid #e5e7eb;white-space:nowrap;">' + escapeHtml_(tsFormatted) + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;white-space:nowrap;"><span style="padding:2px 6px;border-radius:4px;font-size:11px;font-weight:bold;background:' + reasonBadge + ';">' + escapeHtml_(h.reason) + '</span></td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;font-family:monospace;white-space:nowrap;">' + escapeHtml_(h.srcIp) + (h.dstPort ? '<span style="color:#6b7280;"> :' + escapeHtml_(h.dstPort) + '</span>' : '') + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;white-space:nowrap;">' + escapeHtml_(h.country) + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;">' + escapeHtml_(truncate_(h.asn, 40)) + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;white-space:nowrap;"><span style="padding:2px 6px;border-radius:4px;font-weight:bold;background:' + classBadge + ';">' + escapeHtml_(h.classification) + '</span></td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;">' + escapeHtml_(truncate_(h.tags, 55)) + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;font-weight:bold;color:#991b1b;">' + escapeHtml_(h.cves) + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;font-family:monospace;word-break:break-all;">' + escapeHtml_(truncate_(h.httpRequest, 85)) + '</td>' +
                '<td style="padding:6px;border:1px solid #e5e7eb;text-align:right;font-weight:bold;">' + h.count + '</td>' +
                '</tr>';
        }
        html += '</tbody></table>';
    }

    html += '<div style="margin-top:16px;font-size:11px;color:#6b7280;border-top:1px solid #e5e7eb;padding-top:10px;">' +
        'Source: Google Drive / ' + escapeHtml_(CONFIG.ROOT_FOLDER_NAME + '/' + CONFIG.ENRICHED_FOLDER_NAME) +
        ' | Sheet: ' + escapeHtml_(CONFIG.REPORTS_FOLDER_NAME + '/' + CONFIG.INTERESTING_SHEET_NAME) +
        ' | Profiles: ' + escapeHtml_(stats.topProfiles.map(function(p) { return p.key + ' (' + p.count + ')'; }).join(', ') || '-') +
        '</div>';
    html += '</div></div>';

    return html;
}

function buildPlainTextEmail_(stats, sheetInfo, periodLabel, startMs, endMs, isTest) {
    const lines = [
        'GREYNOISE SWARM — DAILY DIGEST ' + periodLabel + (isTest ? ' (TEST)' : ''),
        'Window: ' + Utilities.formatDate(new Date(startMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm') +
            ' - ' + Utilities.formatDate(new Date(endMs), CONFIG.TIMEZONE, 'yyyy-MM-dd HH:mm') + ' (' + CONFIG.TIMEZONE + ')',
        '------------------------------------------------------------',
        'Total sessions: ' + stats.totalSessions + ' (unique IPs: ' + stats.uniqueIpCount + ')',
        'Enrichment coverage: ' + stats.coveragePercent + '% (' + stats.totalSessions + ' enriched / ' +
            stats.rawSessionsCount + ' raw; missing: ' + stats.missingEnrichmentCount + ')',
        'Collection gaps: ' + stats.collectionGaps.length +
            (stats.collectionGaps.length > 0 ? ' (est. missed: ' + stats.estimatedMissingFromGaps + ')' : ''),
        'Interesting hits: ' + stats.interestingEvents.length + ' (new sheet rows added: ' + sheetInfo.addedCount + ')',
        'Sheet: ' + sheetInfo.url,
        'Classifications: malicious ' + (stats.classCounts.malicious || 0) +
            ' | suspicious ' + (stats.classCounts.suspicious || 0) +
            ' | benign ' + (stats.classCounts.benign || 0) +
            ' | unknown ' + (stats.classCounts.unknown || 0),
        'CVE hits: ' + stats.cveEventsCount + ' | Interesting HTTP requests: ' + stats.interestingHttpCount,
        ''
    ];

    if (stats.collectionGaps.length > 0) {
        lines.push('COLLECTION GAPS:');
        for (let g = 0; g < stats.collectionGaps.length; g++) {
            const gap = stats.collectionGaps[g];
            lines.push(
                '  - ' + gap.start_utc + ' .. ' + gap.end_utc +
                ' | got ' + gap.got_count + ' / ' + gap.reported_total +
                ' | reason: ' + (gap.reason || 'split_limit')
            );
        }
        lines.push('');
    }

    if (stats.topCves.length > 0) {
        lines.push('CVEs: ' + stats.topCves.map(function(x) { return x.key + ' (' + x.count + ')'; }).join(', '));
    }
    lines.push('');
    lines.push('INTERESTING HITS (' + stats.topHits.length + ' / ' + stats.totalNotableGroups + ' groups):');

    for (let i = 0; i < stats.topHits.length; i++) {
        const h = stats.topHits[i];
        const ts = Utilities.formatDate(new Date(h.latestTsMs), CONFIG.TIMEZONE, 'MM-dd HH:mm:ss');
        lines.push(
            '[' + ts + '] [' + h.reason + '] ' + h.srcIp + (h.dstPort ? ':' + h.dstPort : '') +
            ' (' + h.country + ', ' + h.asn + ') | ' + h.classification + ' | x' + h.count +
            (h.cves ? ' | CVE: ' + h.cves : '') +
            (h.tags ? ' | Tags: ' + h.tags : '') +
            (h.httpRequest ? ' | HTTP: ' + h.httpRequest : '')
        );
    }

    return lines.join('\n');
}

function kpiCardHtml_(label, value, color) {
    return '<td style="background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;padding:10px 12px;text-align:center;width:20%;">' +
        '<div style="font-size:11px;color:#6b7280;text-transform:uppercase;">' + escapeHtml_(label) + '</div>' +
        '<div style="font-size:19px;font-weight:bold;color:' + color + ';margin-top:4px;">' + escapeHtml_(value) + '</div>' +
        '</td>';
}

function renderTopListHtml_(title, entries, emptyText) {
    let out = '<div style="margin-bottom:12px;">' +
        '<div style="font-size:13px;font-weight:bold;color:#111827;margin-bottom:4px;">' + escapeHtml_(title) + '</div>';
    if (!entries || entries.length === 0) {
        out += '<div style="font-size:12px;color:#6b7280;">' + escapeHtml_(emptyText) + '</div></div>';
        return out;
    }
    out += '<table style="width:100%;border-collapse:collapse;font-size:12px;">';
    for (let i = 0; i < entries.length; i++) {
        out += '<tr>' +
            '<td style="padding:3px 6px;border-bottom:1px solid #f3f4f6;">' + escapeHtml_(truncate_(entries[i].key, 52)) + '</td>' +
            '<td style="padding:3px 6px;border-bottom:1px solid #f3f4f6;text-align:right;font-weight:bold;white-space:nowrap;">' + formatInt_(entries[i].count) + '</td>' +
            '</tr>';
    }
    out += '</table></div>';
    return out;
}

// ============================================================================
// DRIVE, TIMEZONE & UTILITY FUNCTIONS
// ============================================================================

function resolveRecipientEmail_() {
    let base = String(CONFIG.RECIPIENT_EMAIL || '').trim();
    if (base === 'your.email@example.com') {
        throw new Error('Set your email address in CONFIG.RECIPIENT_EMAIL (or leave it empty \'\' to use your Google account).');
    }
    if (!base) {
        base = String(Session.getEffectiveUser().getEmail() || Session.getActiveUser().getEmail() || '').trim();
    }
    if (!base) {
        throw new Error('Could not resolve recipient email address. Please set CONFIG.RECIPIENT_EMAIL manually.');
    }

    const tag = String(CONFIG.PLUS_ALIAS_TAG || '').trim();
    if (tag && base.indexOf('+') === -1 && base.indexOf('@') !== -1) {
        const parts = base.split('@');
        return parts[0] + '+' + tag + '@' + parts[1];
    }
    return base;
}

function getYesterdayBoundsInTimezone_(tz) {
    const now = new Date();
    const todayStr = Utilities.formatDate(now, tz, 'yyyy-MM-dd');
    const todayParts = todayStr.split('-').map(Number);

    const todayNoonUtc = Date.UTC(todayParts[0], todayParts[1] - 1, todayParts[2], 12, 0, 0);
    const yestDate = new Date(todayNoonUtc - 86400000);
    const yestStr = Utilities.formatDate(yestDate, 'UTC', 'yyyy-MM-dd');
    const yestParts = yestStr.split('-').map(Number);

    const startMs = getLocalMidnightUtcMs_(yestParts[0], yestParts[1], yestParts[2], tz);
    const endMs = getLocalMidnightUtcMs_(todayParts[0], todayParts[1], todayParts[2], tz);

    return {
        startMs: startMs,
        endMs: endMs,
        dateLabel: yestStr
    };
}

function getLocalMidnightUtcMs_(year, month, day, tz) {
    const naiveUtcMs = Date.UTC(year, month - 1, day, 0, 0, 0);
    const probe = new Date(naiveUtcMs - 3 * 3600000);
    const offsetStr = Utilities.formatDate(probe, tz, 'Z');
    const match = /^([+-])(\d{2})(\d{2})$/.exec(offsetStr);
    if (!match) {
        return naiveUtcMs;
    }
    const sign = match[1] === '-' ? -1 : 1;
    const offsetMinutes = sign * (Number(match[2]) * 60 + Number(match[3]));
    return naiveUtcMs - offsetMinutes * 60000;
}

function listUtcHourKeysInRange_(startMs, endMs) {
    const keys = [];
    const seen = {};
    let cursor = Math.floor(startMs / 3600000) * 3600000;
    const lastInclusive = Math.max(startMs, endMs - 1);

    while (cursor <= lastInclusive) {
        const hk = Utilities.formatDate(new Date(cursor), 'UTC', 'yyyy-MM-dd_HH');
        if (!seen[hk]) {
            seen[hk] = true;
            keys.push(hk);
        }
        cursor += 3600000;
    }
    return keys;
}

function findHourlyJsonlFile_(baseFolder, hourKey, folderCache) {
    const match = /^(\d{4})-(\d{2})-(\d{2})_(\d{2})$/.exec(String(hourKey || ''));
    if (!match) return null;

    const yFolder = findFolderByName_(baseFolder, match[1], folderCache);
    if (!yFolder) return null;
    const mFolder = findFolderByName_(yFolder, match[2], folderCache);
    if (!mFolder) return null;
    const dFolder = findFolderByName_(mFolder, match[3], folderCache);
    if (!dFolder) return null;

    const fIter = dFolder.getFilesByName(hourKey + '.jsonl');
    return fIter.hasNext() ? fIter.next() : null;
}

function extractRawEventId_(obj) {
    if (!obj || typeof obj !== 'object') return '';
    if (obj.event_meta && obj.event_meta.event_id) {
        return String(obj.event_meta.event_id).trim();
    }
    const id = obj._id || obj.id || obj.session_id || '';
    return id ? String(id).trim() : '';
}

function extractRawTimestampMs_(obj) {
    if (!obj || typeof obj !== 'object') return null;
    const candidates = [
        obj.event_meta && obj.event_meta.timestamp_utc,
        obj.firstPacket,
        obj['@timestamp'],
        obj.timestamp,
        obj.lastPacket
    ];
    for (let i = 0; i < candidates.length; i++) {
        const ms = parseTimestampMs_(candidates[i]);
        if (ms !== null) return ms;
    }
    return null;
}

function parseTimestampMs_(val) {
    if (val === null || val === undefined || val === '') return null;
    if (typeof val === 'number') {
        return val > 100000000000 ? val : val * 1000;
    }
    const str = String(val).trim();
    if (/^\d+(\.\d+)?$/.test(str)) {
        const num = Number(str);
        return num > 100000000000 ? num : num * 1000;
    }
    const ms = new Date(str).getTime();
    return isNaN(ms) ? null : ms;
}

function uniqueSortedStrings_(arr) {
    if (!Array.isArray(arr)) return [];
    const seen = {};
    const out = [];
    for (let i = 0; i < arr.length; i++) {
        if (!arr[i]) continue;
        const s = String(arr[i]);
        if (!seen[s]) {
            seen[s] = true;
            out.push(s);
        }
    }
    out.sort();
    return out;
}

function incrementMap_(map, key) {
    const k = String(key || 'Unknown');
    map[k] = (map[k] || 0) + 1;
}

function topEntries_(map, limit) {
    return Object.keys(map)
        .map(function(k) { return { key: k, count: map[k] }; })
        .sort(function(a, b) {
            if (b.count !== a.count) return b.count - a.count;
            return a.key < b.key ? -1 : (a.key > b.key ? 1 : 0);
        })
        .slice(0, limit);
}

function truncate_(str, maxLen) {
    const s = String(str || '');
    return s.length > maxLen ? (s.slice(0, maxLen - 1) + '…') : s;
}

function formatInt_(n) {
    return String(Number(n) || 0).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function pad2_(n) {
    return n < 10 ? ('0' + n) : String(n);
}

function escapeHtml_(str) {
    return String(str || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        CONFIG: CONFIG,
        INTERESTING_HEADERS: INTERESTING_HEADERS,
        NUMERIC_INTERESTING_HEADERS: NUMERIC_INTERESTING_HEADERS,
        getTextColumnRuns_: getTextColumnRuns_,
        testDailyDigestLast24h: testDailyDigestLast24h,
        sendYesterdayDigest: sendYesterdayDigest,
        installDigestTrigger: installDigestTrigger,
        removeDigestTrigger: removeDigestTrigger,
        runDigestAndSheetForRange_: runDigestAndSheetForRange_,
        collectDigestAndInteresting_: collectDigestAndInteresting_,
        measureRawCoverage_: measureRawCoverage_,
        loadCollectionGapsInRange_: loadCollectionGapsInRange_,
        classifyInterestingEvent_: classifyInterestingEvent_,
        sanitizeSheetCell_: sanitizeSheetCell_,
        syncInterestingToSheet_: syncInterestingToSheet_,
        folderCacheKey_: folderCacheKey_,
        findFolderByName_: findFolderByName_,
        getOrCreateFolder_: getOrCreateFolder_,
        getOrCreateSpreadsheet_: getOrCreateSpreadsheet_,
        ensureSheetHeaders_: ensureSheetHeaders_,
        getExistingSheetIds_: getExistingSheetIds_,
        buildHtmlEmail_: buildHtmlEmail_,
        buildPlainTextEmail_: buildPlainTextEmail_,
        kpiCardHtml_: kpiCardHtml_,
        renderTopListHtml_: renderTopListHtml_,
        resolveRecipientEmail_: resolveRecipientEmail_,
        getYesterdayBoundsInTimezone_: getYesterdayBoundsInTimezone_,
        getLocalMidnightUtcMs_: getLocalMidnightUtcMs_,
        listUtcHourKeysInRange_: listUtcHourKeysInRange_,
        findHourlyJsonlFile_: findHourlyJsonlFile_,
        extractRawEventId_: extractRawEventId_,
        extractRawTimestampMs_: extractRawTimestampMs_,
        parseTimestampMs_: parseTimestampMs_,
        uniqueSortedStrings_: uniqueSortedStrings_,
        incrementMap_: incrementMap_,
        topEntries_: topEntries_,
        truncate_: truncate_,
        formatInt_: formatInt_,
        pad2_: pad2_,
        escapeHtml_: escapeHtml_
    };
}
