/**
 * GreyNoise Swarm Archive v1.1.0 (Schema v3.1) — 100% Lossless Collection, Gap Tracking & Enrichment
 *
 * Folder structure (symmetrical UTC hourly layout):
 *   GreyNoise Swarm Archive/
 *     01_Raw/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl
 *     02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl
 *     03_Reports/collection_gaps.jsonl
 *
 * Note: The interesting hits spreadsheet (03_Reports/GreyNoise_Interesting_Hits)
 * and daily digest email are handled in the separate daily-digest project.
 */

const CONFIG = {
    // 1. API KEY STORAGE (stored in Apps Script Project Settings -> Script Properties, never in code)
    API_KEY_PROP_NAME: 'GREYNOISE_API_KEY',

    // 2. START TIME & PROFILE FILTERING
    // Set your collection start timestamp in UTC ISO format (e.g., '2026-01-01T00:00:00Z')
    ONLY_AFTER_UTC: '2026-01-01T00:00:00Z',
    EXCLUDE_PROFILES: ['Google Web Server'],
    INCLUDE_ONLY_PROFILES: [], // Leave empty or restrict to specific personas, e.g., ['FUXA']

    // 3. DRIVE FOLDERS (isolated from other CTI datasets)
    ROOT_FOLDER_NAME: 'GreyNoise Swarm Archive',
    RAW_FOLDER_NAME: '01_Raw',
    ENRICHED_FOLDER_NAME: '02_Enriched',
    REPORTS_FOLDER_NAME: '03_Reports',
    GAPS_LOG_FILENAME: 'collection_gaps.jsonl',

    // 4. GREYNOISE v3 API & 100% COLLECTION SETTINGS
    SESSIONS_API_URL: 'https://api.greynoise.io/v3/sessions',
    COMMUNITY_API_URL: 'https://api.greynoise.io/v3/community',
    SESSION_SCOPE: 'workspace',
    SESSION_QUERY: '',

    PAGE_SIZE: 100,             // Requested page size (if API caps responses, automatic splitting captures the rest)
    FETCH_BLOCK_MINUTES: 15,    // Chronological fetch block size (saved to Drive block by block)
    // Backward overlap for delayed PCAP ingestion batches (idempotent).
    // Calibrate from the P99.9 of event_meta.ingest_delay_ms observed in your archive rather than guessing.
    OVERLAP_MINUTES: 20,
    MIN_SPLIT_WINDOW_MS: 100,   // Minimum time-window split granularity (100 ms)
    MAX_SPLIT_FANOUT: 12,       // Maximum sub-windows created when splitting an oversized window
    MAX_SPLIT_DEPTH: 10,        // Maximum recursive split depth per block
    MAX_COLLECT_RUNTIME_MS: 180000, // 3-minute sub-budget for raw collection inside collectAndEnrich()
    MAX_RUNTIME_MS: 270000,     // 4.5-minute total safety budget (Apps Script hard limit is 6 minutes)

    // Session detail fetch (/v3/sessions/{id}):
    // 'payload_only' = fetches full session details whenever payload data exists (recommended)
    // 'all' = fetches details for every session, 'none' = uses list response only
    DETAIL_FETCH_MODE: 'payload_only',
    MAX_DETAIL_FETCHES_PER_RUN: 30,

    // Optional live IP enrichment via GreyNoise Community API (6-hour cache)
    ENABLE_LIVE_IP_LOOKUP: true,
    LIVE_LOOKUP_ONLY_WHEN_NEEDED: true, // Looks up only when classification=unknown or payload > 0
    MAX_IP_LOOKUPS_PER_RUN: 25,

    // 5. ENRICHMENT WINDOW
    ENRICH_LOOKBACK_HOURS: 6,   // Number of recent UTC hours checked during each enrichment run

    // 6. UNIFIED TRIGGER INTERVAL (allowed minute values: 1, 5, 10, 15, 30, or >= 60 for hourly)
    PIPELINE_POLL_MINUTES: 10
};

const WATERMARK_PROP_KEY = 'GN_SWARM_RAW_WATERMARK_MS_V3';

// ============================================================================
// MAIN ENTRY POINTS (selectable from the Apps Script toolbar dropdown)
// ============================================================================

/**
 * Optional helper to store your GreyNoise API key in Script Properties.
 * Recommended alternative: Project Settings -> Script Properties -> GREYNOISE_API_KEY.
 */
function setApiKey(apiKey) {
    const cleaned = String(apiKey || '').trim();
    if (!cleaned || cleaned === 'YOUR_GREYNOISE_API_KEY_HERE') {
        throw new Error(
            'Provide a valid API key to setApiKey(apiKey), or set ' +
            (CONFIG.API_KEY_PROP_NAME || 'GREYNOISE_API_KEY') +
            ' in Apps Script Project Settings -> Script Properties.'
        );
    }
    const propName = CONFIG.API_KEY_PROP_NAME || 'GREYNOISE_API_KEY';
    PropertiesService.getScriptProperties().setProperty(propName, cleaned);
    Logger.log('Saved API key to Script Properties under "' + propName + '" (length: ' + cleaned.length + ' chars).');
}

/**
 * 1. Verifies API key connectivity against both the Community and Sessions APIs.
 */
function testApiKey() {
    const apiKey = getCleanApiKey_();
    Logger.log('API key loaded from Script Properties (length: ' + apiKey.length + ' chars).');

    const commRes = executeGreyNoiseGet_(CONFIG.COMMUNITY_API_URL + '/8.8.8.8', 2);
    Logger.log('[Community API] HTTP ' + commRes.code + ' => ' + (commRes.text || '').slice(0, 220));

    const nowMs = Date.now();
    const cutoffMs = parseIsoToMs_(CONFIG.ONLY_AFTER_UTC);
    const startMs = (cutoffMs !== null && cutoffMs < nowMs) ? Math.max(cutoffMs, nowMs - 3600000) : (nowMs - 3600000);
    const sessUrl = buildSessionsUrl_(null, new Date(startMs).toISOString(), new Date(nowMs).toISOString(), 5);
    const sessRes = executeGreyNoiseGet_(sessUrl, 2);
    Logger.log('[Sessions API] URL: ' + sessUrl);
    Logger.log('[Sessions API] HTTP ' + sessRes.code + ' => ' + (sessRes.text || '').slice(0, 300));
}

/**
 * 2. Runs the combined collection + enrichment pipeline under a single lock.
 * Used by the unified scheduled trigger to eliminate lock starvation.
 */
function collectAndEnrich() {
    return withScriptLock_('collectAndEnrich', function() {
        const runStartMs = Date.now();
        const folderCache = {};
        const collectDeadlineMs = runStartMs + Math.min(CONFIG.MAX_COLLECT_RUNTIME_MS, CONFIG.MAX_RUNTIME_MS);
        const totalDeadlineMs = runStartMs + CONFIG.MAX_RUNTIME_MS;

        runRawCollection_(runStartMs, collectDeadlineMs, folderCache);

        if (Date.now() >= totalDeadlineMs) {
            Logger.log('Enrichment skipped: total runtime budget exhausted after raw collection.');
            return;
        }

        const hourKeys = getRecentHourKeysUtc_(CONFIG.ENRICH_LOOKBACK_HOURS);
        enrichSpecificHourKeys_(hourKeys, totalDeadlineMs, folderCache);
    });
}

/**
 * 3. Runs the full pipeline manually (alias for collectAndEnrich).
 */
function runFullPipeline() {
    Logger.log('=== Starting full pipeline run (v1.1.0 / schema v3.1) ===');
    collectAndEnrich();
    Logger.log('=== Full pipeline run complete ===');
}

/**
 * 4. Resets the collection watermark back to ONLY_AFTER_UTC.
 * Use this only if you want to re-collect all sessions from the configured start timestamp.
 */
function resetWatermark() {
    PropertiesService.getScriptProperties().deleteProperty(WATERMARK_PROP_KEY);
    Logger.log('Collection watermark reset. Next run will start from ONLY_AFTER_UTC: ' + CONFIG.ONLY_AFTER_UTC);
}

/**
 * Standalone PHASE 1: Fetches 100% of new sessions (with automatic time-window splitting)
 * and saves them into hourly files: 01_Raw/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl
 */
function collectRawSessions() {
    return withScriptLock_('collectRawSessions', function() {
        const runStartMs = Date.now();
        const deadlineMs = runStartMs + CONFIG.MAX_RUNTIME_MS;
        return runRawCollection_(runStartMs, deadlineMs, {});
    });
}

/**
 * Standalone PHASE 2: Enriches recent hourly raw JSONL files into the unified v3.1 schema
 * under matching hourly paths: 02_Enriched/YYYY/MM/DD/YYYY-MM-DD_HH.jsonl
 */
function enrichSessions() {
    return withScriptLock_('enrichSessions', function() {
        const deadlineMs = Date.now() + CONFIG.MAX_RUNTIME_MS;
        const hourKeys = getRecentHourKeysUtc_(CONFIG.ENRICH_LOOKBACK_HOURS);
        return enrichSpecificHourKeys_(hourKeys, deadlineMs, {});
    });
}

/**
 * Run manually when needed to backfill enrichment across the entire historical raw archive.
 */
function enrichFullArchive() {
    return withScriptLock_('enrichFullArchive', function() {
        const deadlineMs = Date.now() + CONFIG.MAX_RUNTIME_MS;
        const folderCache = {};
        const rootFolder = getOrCreateFolder_(null, CONFIG.ROOT_FOLDER_NAME, folderCache);
        const rawFolder = getOrCreateFolder_(rootFolder, CONFIG.RAW_FOLDER_NAME, folderCache);
        const allHours = collectAllHourKeysInFolder_(rawFolder);
        return enrichSpecificHourKeys_(allHours, deadlineMs, folderCache);
    });
}

/**
 * Installs a single unified time-based trigger for collectAndEnrich() (default every 10 min)
 * so raw collection and enrichment never contend for the script lock.
 */
function installTriggers() {
    removeTriggers();
    createIntervalTrigger_('collectAndEnrich', CONFIG.PIPELINE_POLL_MINUTES);

    Logger.log(
        'Unified trigger installed | collectAndEnrich every ' +
        CONFIG.PIPELINE_POLL_MINUTES + ' min.'
    );
}

/**
 * Removes all scheduled triggers for this project.
 */
function removeTriggers() {
    const triggers = ScriptApp.getProjectTriggers();
    for (let i = 0; i < triggers.length; i++) {
        ScriptApp.deleteTrigger(triggers[i]);
    }
    Logger.log('All project triggers removed.');
}

function createIntervalTrigger_(handlerName, minutes) {
    const mins = Number(minutes) || 10;
    const builder = ScriptApp.newTrigger(handlerName).timeBased();
    if (mins >= 60) {
        const hours = Math.max(1, Math.round(mins / 60));
        builder.everyHours(hours).create();
        return;
    }
    const allowed = [1, 5, 10, 15, 30];
    let chosen = 10;
    for (let i = 0; i < allowed.length; i++) {
        if (allowed[i] >= mins) {
            chosen = allowed[i];
            break;
        }
        chosen = allowed[i];
    }
    builder.everyMinutes(chosen).create();
}

// ============================================================================
// CORE RAW COLLECTION WORKER
// ============================================================================

function runRawCollection_(runStartMs, deadlineMs, folderCache) {
    getCleanApiKey_();
    const nowMs = runStartMs;
    const cutoffMs = parseIsoToMs_(CONFIG.ONLY_AFTER_UTC);

    if (cutoffMs !== null && cutoffMs >= nowMs) {
        Logger.log('Raw collection: ONLY_AFTER_UTC (' + CONFIG.ONLY_AFTER_UTC + ') is in the future, waiting.');
        return { added: 0, gapsRecorded: 0 };
    }

    const props = PropertiesService.getScriptProperties();
    const savedWatermarkRaw = props.getProperty(WATERMARK_PROP_KEY);
    const savedWatermarkMs = savedWatermarkRaw ? Number(savedWatermarkRaw) : null;
    const overlapMs = Math.max(0, Number(CONFIG.OVERLAP_MINUTES) || 0) * 60000;

    let fetchStartMs;
    if (savedWatermarkMs && !isNaN(savedWatermarkMs)) {
        fetchStartMs = savedWatermarkMs - overlapMs;
        if (cutoffMs !== null && fetchStartMs < cutoffMs) {
            fetchStartMs = cutoffMs;
        }
    } else {
        fetchStartMs = cutoffMs !== null ? cutoffMs : (nowMs - 3600000);
    }

    if (fetchStartMs >= nowMs) {
        Logger.log('Raw collection: no new time window to fetch.');
        return { added: 0, gapsRecorded: 0 };
    }

    const cache = folderCache || {};
    const rootFolder = getOrCreateFolder_(null, CONFIG.ROOT_FOLDER_NAME, cache);
    const rawFolder = getOrCreateFolder_(rootFolder, CONFIG.RAW_FOLDER_NAME, cache);

    const blockMs = Math.max(1, Number(CONFIG.FETCH_BLOCK_MINUTES) || 15) * 60000;
    const hourIndexCache = {};

    let totalAdded = 0;
    let totalSkippedOld = 0;
    let totalSkippedProfile = 0;
    let totalSkippedDup = 0;
    let totalDetailFetches = 0;
    let totalApiCalls = 0;
    let totalReportedInBlocks = 0;
    let blocksCompleted = 0;
    let stoppedByBudget = false;
    let lastCompletedEndMs = savedWatermarkMs || fetchStartMs;
    const allGaps = [];

    let cursorStartMs = fetchStartMs;

    while (cursorStartMs < nowMs) {
        if (Date.now() > deadlineMs) {
            stoppedByBudget = true;
            break;
        }

        const cursorEndMs = Math.min(nowMs, cursorStartMs + blockMs);
        const blockResult = fetchAllSessionsInWindow_(cursorStartMs, cursorEndMs, deadlineMs);
        totalApiCalls += blockResult.apiCalls;
        if (blockResult.initialTotal !== null) {
            totalReportedInBlocks += blockResult.initialTotal;
        }
        if (Array.isArray(blockResult.gaps) && blockResult.gaps.length > 0) {
            for (let g = 0; g < blockResult.gaps.length; g++) {
                allGaps.push(blockResult.gaps[g]);
            }
        }

        const newEntriesByHour = {};
        const pendingIdsByHour = {};
        const sessions = blockResult.sessions;

        for (let i = 0; i < sessions.length; i++) {
            let item = sessions[i];
            if (!item || typeof item !== 'object') continue;

            const eventId = extractEventId_(item);
            if (!eventId) continue;

            const tsMs = extractEventTimestampMs_(item);
            if (cutoffMs !== null && tsMs !== null && tsMs < cutoffMs) {
                totalSkippedOld++;
                continue;
            }

            const profileName = extractProfileName_(item);
            if (!isProfileAllowed_(profileName)) {
                totalSkippedProfile++;
                continue;
            }

            const validMs = tsMs !== null ? tsMs : cursorStartMs;
            const hourKey = formatHourKeyUtc_(validMs);

            if (!hourIndexCache[hourKey]) {
                hourIndexCache[hourKey] = readHourlyJsonlIndex_(rawFolder, hourKey, cache);
            }
            if (!pendingIdsByHour[hourKey]) {
                pendingIdsByHour[hourKey] = {};
            }

            if (hourIndexCache[hourKey].ids[eventId] || pendingIdsByHour[hourKey][eventId]) {
                totalSkippedDup++;
                continue;
            }

            const shouldFetchDetail =
                CONFIG.DETAIL_FETCH_MODE === 'all' ||
                (CONFIG.DETAIL_FETCH_MODE === 'payload_only' && hasPayloadData_(item));

            if (
                shouldFetchDetail &&
                totalDetailFetches < CONFIG.MAX_DETAIL_FETCHES_PER_RUN &&
                Date.now() <= deadlineMs
            ) {
                totalDetailFetches++;
                const detailed = fetchSessionDetailById_(eventId);
                if (detailed && typeof detailed === 'object') {
                    item = Object.assign({}, item, detailed);
                }
            }

            const line = serializeSingleLineJson_(item);
            if (!line) continue;

            if (!newEntriesByHour[hourKey]) {
                newEntriesByHour[hourKey] = [];
            }
            newEntriesByHour[hourKey].push({
                id: eventId,
                tsMs: validMs,
                line: line
            });

            pendingIdsByHour[hourKey][eventId] = true;
            totalAdded++;
        }

        // Persist this block's new lines to Drive immediately using the in-memory index cache
        const updatedHours = Object.keys(newEntriesByHour);
        for (let h = 0; h < updatedHours.length; h++) {
            const hk = updatedHours[h];
            mergeAndWriteHourlyJsonl_(rawFolder, hk, newEntriesByHour[hk], hourIndexCache[hk], cache);
        }

        if (!blockResult.completed) {
            stoppedByBudget = true;
            break;
        }

        blocksCompleted++;
        lastCompletedEndMs = cursorEndMs;
        props.setProperty(WATERMARK_PROP_KEY, String(lastCompletedEndMs));
        cursorStartMs = cursorEndMs;
    }

    let gapsWritten = 0;
    if (allGaps.length > 0) {
        gapsWritten = appendCollectionGaps_(rootFolder, allGaps, cache);
    }

    Logger.log(
        'Raw collection complete | Window: ' + new Date(fetchStartMs).toISOString() + ' .. ' + new Date(lastCompletedEndMs).toISOString() +
        ' | Blocks: ' + blocksCompleted +
        ' | API calls: ' + totalApiCalls +
        ' | API reported total: ' + totalReportedInBlocks +
        ' | Added new: ' + totalAdded +
        ' | Detail fetches: ' + totalDetailFetches +
        ' | Skipped old: ' + totalSkippedOld +
        ' | Skipped profile: ' + totalSkippedProfile +
        ' | Skipped duplicates: ' + totalSkippedDup +
        ' | Collection gaps: ' + allGaps.length + (gapsWritten > 0 ? ' (new logged: ' + gapsWritten + ')' : '') +
        (stoppedByBudget ? ' | NOTE: Runtime budget reached; resuming from watermark on next run.' : '')
    );

    return {
        added: totalAdded,
        gapsRecorded: allGaps.length,
        gapsWritten: gapsWritten,
        stoppedByBudget: stoppedByBudget
    };
}

// ============================================================================
// 100% SESSION FETCHING (PAGINATION + AUTOMATIC TIME-WINDOW SPLITTING)
// ============================================================================

function fetchAllSessionsInWindow_(windowStartMs, windowEndMs, deadlineMs) {
    const collectedById = {};
    const stack = [{ startMs: windowStartMs, endMs: windowEndMs, depth: 0 }];
    const gaps = [];
    let apiCalls = 0;
    let initialTotal = null;
    let completed = true;

    while (stack.length > 0) {
        if (Date.now() > deadlineMs) {
            completed = false;
            break;
        }

        const w = stack.pop();
        if (w.endMs <= w.startMs) continue;

        const startIso = new Date(w.startMs).toISOString();
        const endIso = new Date(w.endMs).toISOString();
        const res = fetchSessionsPageWithPagination_(startIso, endIso, deadlineMs);
        apiCalls += res.apiCalls;

        if (initialTotal === null && res.total !== null) {
            initialTotal = res.total;
        }

        for (let i = 0; i < res.sessions.length; i++) {
            const s = res.sessions[i];
            const id = extractEventId_(s);
            if (id) {
                collectedById[id] = s;
            }
        }

        if (!res.completed) {
            completed = false;
            break;
        }

        const gotCount = res.sessions.length;
        const reportedTotal = res.total;
        const span = w.endMs - w.startMs;

        // If the API reported more sessions than it returned, recursively split the window
        if (reportedTotal !== null && reportedTotal > gotCount) {
            const canSplit = span > CONFIG.MIN_SPLIT_WINDOW_MS && w.depth < CONFIG.MAX_SPLIT_DEPTH;
            if (canSplit) {
                let numChunks = 2;
                if (gotCount > 0) {
                    numChunks = Math.ceil((reportedTotal / gotCount) * 1.35);
                }
                numChunks = Math.min(CONFIG.MAX_SPLIT_FANOUT, Math.max(2, numChunks));

                for (let c = numChunks - 1; c >= 0; c--) {
                    const subStart = Math.floor(w.startMs + (span * c) / numChunks);
                    const subEnd = (c === numChunks - 1)
                        ? w.endMs
                        : Math.floor(w.startMs + (span * (c + 1)) / numChunks);

                    if (subEnd > subStart) {
                        stack.push({ startMs: subStart, endMs: subEnd, depth: w.depth + 1 });
                    }
                }
            } else {
                // Record unresolvable burst gap without deadlocking the watermark
                const reason = (span <= CONFIG.MIN_SPLIT_WINDOW_MS && w.depth >= CONFIG.MAX_SPLIT_DEPTH)
                    ? 'min_window_and_max_depth'
                    : (span <= CONFIG.MIN_SPLIT_WINDOW_MS ? 'min_window_reached' : 'max_depth_reached');
                const estimatedMissing = Math.max(0, reportedTotal - gotCount);
                gaps.push({
                    start_utc: startIso,
                    end_utc: endIso,
                    got_count: gotCount,
                    reported_total: reportedTotal,
                    estimated_missing: estimatedMissing,
                    reason: reason,
                    depth: w.depth,
                    span_ms: span,
                    detected_at_utc: new Date().toISOString()
                });
                Logger.log(
                    'Warning: collection gap recorded (' + reason + ') between ' + startIso + ' .. ' + endIso +
                    ' (fetched ' + gotCount + ' / ' + reportedTotal + ', estimated missing: ' + estimatedMissing + ').'
                );
            }
        }
    }

    const allSessions = [];
    const ids = Object.keys(collectedById);
    for (let k = 0; k < ids.length; k++) {
        allSessions.push(collectedById[ids[k]]);
    }

    return {
        sessions: allSessions,
        apiCalls: apiCalls,
        initialTotal: initialTotal,
        completed: completed,
        gaps: gaps
    };
}

function fetchSessionsPageWithPagination_(startIso, endIso, deadlineMs) {
    const collected = [];
    const seenCursors = {};
    let cursor = null;
    let total = null;
    let apiCalls = 0;
    let completed = true;

    while (true) {
        if (Date.now() > deadlineMs) {
            completed = false;
            break;
        }

        const url = buildSessionsUrl_(cursor, startIso, endIso);
        const res = executeGreyNoiseGet_(url, 3);
        apiCalls++;

        if (res.code === 401) {
            throw new Error(
                'GreyNoise API rejected the key (HTTP 401 unauthorized). ' +
                'Check Script Property "' + (CONFIG.API_KEY_PROP_NAME || 'GREYNOISE_API_KEY') + '".'
            );
        }

        if (res.code < 200 || res.code >= 300 || !res.text) {
            throw new Error(
                'GreyNoise Sessions API error (HTTP ' + res.code + ') URL: ' + url +
                ' | Response: ' + (res.text || '').slice(0, 250)
            );
        }

        let parsed;
        try {
            parsed = JSON.parse(res.text);
        } catch (e) {
            throw new Error('GreyNoise Sessions API returned invalid JSON.');
        }

        let pageSessions = [];
        if (Array.isArray(parsed)) {
            pageSessions = parsed;
        } else if (parsed && typeof parsed === 'object') {
            pageSessions = parsed.sessions || parsed.data || parsed.items || parsed.results || [];
            if (total === null && parsed.total !== undefined && !isNaN(Number(parsed.total))) {
                total = Number(parsed.total);
            }
        }

        if (Array.isArray(pageSessions)) {
            for (let i = 0; i < pageSessions.length; i++) {
                collected.push(pageSessions[i]);
            }
        }

        const nextCursor = (parsed && typeof parsed === 'object')
            ? (parsed.next || parsed.scroll_id || parsed.next_cursor || parsed.next_page || parsed.cursor || parsed.page_token || null)
            : null;

        if (!nextCursor || seenCursors[String(nextCursor)] || pageSessions.length === 0) {
            break;
        }

        seenCursors[String(nextCursor)] = true;
        cursor = String(nextCursor);
    }

    return {
        total: total,
        sessions: collected,
        apiCalls: apiCalls,
        completed: completed
    };
}

function buildSessionsUrl_(cursor, startIso, endIso, sizeOverride) {
    if (cursor && (cursor.indexOf('http://') === 0 || cursor.indexOf('https://') === 0)) {
        return cursor;
    }

    const size = Math.min(100, Math.max(1, Number(sizeOverride || CONFIG.PAGE_SIZE) || 100));
    const params = [
        'scope=' + encodeURIComponent(CONFIG.SESSION_SCOPE || 'workspace'),
        'start_time=' + encodeURIComponent(startIso),
        'end_time=' + encodeURIComponent(endIso),
        'size=' + encodeURIComponent(String(size))
    ];

    if (CONFIG.SESSION_QUERY && String(CONFIG.SESSION_QUERY).trim()) {
        params.push('query=' + encodeURIComponent(String(CONFIG.SESSION_QUERY).trim()));
    }
    if (cursor) {
        params.push('scroll_id=' + encodeURIComponent(String(cursor)));
    }

    return CONFIG.SESSIONS_API_URL + '?' + params.join('&');
}

function fetchSessionDetailById_(sessionId) {
    const url = CONFIG.SESSIONS_API_URL + '/' + encodeURIComponent(sessionId) +
        '?scope=' + encodeURIComponent(CONFIG.SESSION_SCOPE || 'workspace');
    const res = executeGreyNoiseGet_(url, 2);
    if (res.code < 200 || res.code >= 300 || !res.text) {
        Logger.log('Session detail fetch failed (' + sessionId + ', HTTP ' + res.code + ').');
        return null;
    }
    try {
        const parsed = JSON.parse(res.text);
        if (parsed && typeof parsed === 'object' && parsed.session && typeof parsed.session === 'object') {
            return parsed.session;
        }
        return parsed;
    } catch (e) {
        return null;
    }
}

function fetchCommunityIpContext_(ip) {
    const cache = CacheService.getScriptCache();
    const cacheKey = 'gn_ip_v3_' + ip;
    const cached = cache.get(cacheKey);
    if (cached) {
        try {
            const obj = JSON.parse(cached);
            obj._status = 'cached';
            return obj;
        } catch (e) {}
    }

    const url = CONFIG.COMMUNITY_API_URL + '/' + encodeURIComponent(ip);
    const res = executeGreyNoiseGet_(url, 1);

    if (res.code === 429 || res.code === 401 || res.code === 403) {
        Logger.log('Community IP lookup paused for this run (HTTP ' + res.code + ').');
        return { _rateLimited: true, _status: 'rate_limited' };
    }

    if (res.code === 404) {
        const notSeen = {
            noise: false,
            riot: false,
            message: 'IP not observed scanning the internet.',
            _status: 'not_observed'
        };
        cache.put(cacheKey, JSON.stringify(notSeen), 21600);
        return notSeen;
    }

    if (res.code < 200 || res.code >= 300 || !res.text) {
        return null;
    }

    try {
        const parsed = JSON.parse(res.text);
        parsed._status = 'hit';
        cache.put(cacheKey, JSON.stringify(parsed), 21600);
        return parsed;
    } catch (e) {
        return null;
    }
}

function getCleanApiKey_() {
    const propName = CONFIG.API_KEY_PROP_NAME || 'GREYNOISE_API_KEY';
    const propVal = PropertiesService.getScriptProperties().getProperty(propName);
    const key = String(propVal || '').trim();
    if (!key || key === 'YOUR_GREYNOISE_API_KEY_HERE') {
        throw new Error(
            'GreyNoise API key not configured. Add Script Property "' + propName +
            '" in Apps Script Project Settings -> Script Properties (or call setApiKey(key)).'
        );
    }
    return key;
}

function executeGreyNoiseGet_(url, maxAttempts) {
    const apiKey = getCleanApiKey_();
    const attempts = Math.max(1, Number(maxAttempts) || 1);
    let lastResult = { code: 0, text: '' };

    for (let a = 1; a <= attempts; a++) {
        const response = UrlFetchApp.fetch(url, {
            method: 'get',
            headers: {
                'key': apiKey,
                'Accept': 'application/json'
            },
            muteHttpExceptions: true
        });

        lastResult = {
            code: response.getResponseCode(),
            text: response.getContentText()
        };

        const retryable = lastResult.code === 429 || (lastResult.code >= 500 && lastResult.code < 600);
        if (!retryable || a === attempts) {
            return lastResult;
        }

        Utilities.sleep(1000 * a);
    }

    return lastResult;
}

// ============================================================================
// ENRICHMENT LOGIC & UNIFIED v3.1 SCHEMA
// ============================================================================

function enrichSpecificHourKeys_(hourKeys, deadlineMs, folderCache) {
    const cache = folderCache || {};
    const cutoffMs = parseIsoToMs_(CONFIG.ONLY_AFTER_UTC);
    const rootFolder = getOrCreateFolder_(null, CONFIG.ROOT_FOLDER_NAME, cache);
    const rawFolder = getOrCreateFolder_(rootFolder, CONFIG.RAW_FOLDER_NAME, cache);
    const enrichedFolder = getOrCreateFolder_(rootFolder, CONFIG.ENRICHED_FOLDER_NAME, cache);

    const runIpCache = {};
    let ipLookupsUsed = 0;
    let ipRateLimited = false;
    let stoppedByBudget = false;

    let enrichedTotal = 0;
    let skippedDup = 0;
    let skippedOld = 0;
    let skippedProfile = 0;
    let hoursChecked = 0;

    for (let h = 0; h < hourKeys.length; h++) {
        if (Date.now() > deadlineMs) {
            stoppedByBudget = true;
            break;
        }

        const hourKey = hourKeys[h];
        const rawIdx = readHourlyJsonlIndex_(rawFolder, hourKey, cache);
        if (rawIdx.entries.length === 0) {
            continue;
        }

        hoursChecked++;
        const enrichedIdx = readHourlyJsonlIndex_(enrichedFolder, hourKey, cache);
        const newEntries = [];
        const batchSeenIds = {};

        for (let i = 0; i < rawIdx.entries.length; i++) {
            if (Date.now() > deadlineMs) {
                stoppedByBudget = true;
                break;
            }

            let rawObj;
            try {
                rawObj = JSON.parse(rawIdx.entries[i].line);
            } catch (e) {
                continue;
            }

            const eventId = extractEventId_(rawObj);
            if (!eventId) continue;

            if (enrichedIdx.ids[eventId] || batchSeenIds[eventId]) {
                skippedDup++;
                continue;
            }

            const tsMs = extractEventTimestampMs_(rawObj);
            if (cutoffMs !== null && tsMs !== null && tsMs < cutoffMs) {
                skippedOld++;
                continue;
            }

            const profileName = extractProfileName_(rawObj);
            if (!isProfileAllowed_(profileName)) {
                skippedProfile++;
                continue;
            }

            const srcIp = (rawObj.source && rawObj.source.ip) ? String(rawObj.source.ip).trim() : '';
            const baseClass = rawObj.classification ? String(rawObj.classification).toLowerCase() : 'unknown';
            const needsLookup =
                !CONFIG.LIVE_LOOKUP_ONLY_WHEN_NEEDED ||
                baseClass === 'unknown' ||
                hasPayloadData_(rawObj);

            let ipContext = null;
            if (CONFIG.ENABLE_LIVE_IP_LOOKUP && !ipRateLimited && needsLookup && srcIp) {
                if (runIpCache[srcIp] !== undefined) {
                    ipContext = runIpCache[srcIp];
                } else if (ipLookupsUsed < CONFIG.MAX_IP_LOOKUPS_PER_RUN) {
                    const lookupRes = fetchCommunityIpContext_(srcIp);
                    if (lookupRes && lookupRes._rateLimited) {
                        ipRateLimited = true;
                        ipContext = lookupRes;
                    } else {
                        if (!lookupRes || lookupRes._status !== 'cached') {
                            ipLookupsUsed++;
                        }
                        ipContext = lookupRes;
                        runIpCache[srcIp] = ipContext;
                    }
                }
            }

            const validMs = tsMs !== null ? tsMs : Date.now();
            const unified = buildUnifiedRecord_(rawObj, eventId, validMs, ipContext);
            const line = serializeSingleLineJson_(unified);
            if (!line) continue;

            newEntries.push({
                id: eventId,
                tsMs: validMs,
                line: line
            });

            batchSeenIds[eventId] = true;
            enrichedTotal++;
        }

        if (newEntries.length > 0) {
            mergeAndWriteHourlyJsonl_(enrichedFolder, hourKey, newEntries, enrichedIdx, cache);
        }

        if (stoppedByBudget) {
            break;
        }
    }

    Logger.log(
        'Enrichment complete | Hours checked: ' + hoursChecked +
        ' | Enriched new: ' + enrichedTotal +
        ' | Live IP lookups: ' + ipLookupsUsed +
        (ipRateLimited ? ' (Community quota reached, continued with local metadata)' : '') +
        ' | Skipped old: ' + skippedOld +
        ' | Skipped profile: ' + skippedProfile +
        ' | Skipped duplicates: ' + skippedDup +
        (stoppedByBudget ? ' | NOTE: Runtime budget reached; remaining records will process on next run.' : '')
    );

    return {
        enrichedTotal: enrichedTotal,
        hoursChecked: hoursChecked,
        stoppedByBudget: stoppedByBudget
    };
}

function buildUnifiedRecord_(raw, eventId, validMs, ipContext) {
    const isoUtc = new Date(validMs).toISOString();
    const firstPktMs = normalizeToEpochMs_(raw.firstPacket);
    const lastPktMs = normalizeToEpochMs_(raw.lastPacket);
    const spiGenMs = normalizeToEpochMs_(raw.spiGenTimestamp);
    const spiLoaderMs = normalizeToEpochMs_(raw.spiLoaderTimestamp);
    const durationMs = (firstPktMs !== null && lastPktMs !== null && lastPktMs >= firstPktMs)
        ? (lastPktMs - firstPktMs)
        : toNullableNumber_(raw.length);
    const ingestDelayMs = (firstPktMs !== null && spiLoaderMs !== null && spiLoaderMs >= firstPktMs)
        ? (spiLoaderMs - firstPktMs)
        : null;

    const gnMeta = (raw.gnMetadata && typeof raw.gnMetadata === 'object') ? raw.gnMetadata : {};
    const src = (raw.source && typeof raw.source === 'object') ? raw.source : {};
    const dst = (raw.destination && typeof raw.destination === 'object') ? raw.destination : {};
    const client = (raw.client && typeof raw.client === 'object') ? raw.client : {};
    const server = (raw.server && typeof raw.server === 'object') ? raw.server : {};
    const srcMeta = (raw.sourceMetadata && typeof raw.sourceMetadata === 'object') ? raw.sourceMetadata : {};
    const dstMeta = (raw.destinationMetadata && typeof raw.destinationMetadata === 'object') ? raw.destinationMetadata : {};
    const net = (raw.network && typeof raw.network === 'object') ? raw.network : {};

    const tagInfo = extractActorsTagsAndCves_(raw);
    const tcpFp = extractTcpFingerprint_(raw);
    const appPayload = extractApplicationPayload_(raw);
    const protocols = toStringArray_(raw.protocol);

    const sessionClassification = raw.classification ? String(raw.classification) : 'unknown';
    const lookup = (ipContext && typeof ipContext === 'object') ? ipContext : {};
    const mergedClassification = lookup.classification ? String(lookup.classification) : sessionClassification;

    return {
        event_meta: {
            event_id: eventId,
            timestamp_utc: isoUtc,
            timestamp_raw: raw['@timestamp'] !== undefined ? raw['@timestamp'] : (raw.firstPacket || raw.timestamp || ''),
            first_packet_utc: firstPktMs !== null ? new Date(firstPktMs).toISOString() : '',
            first_packet_ms: firstPktMs,
            last_packet_utc: lastPktMs !== null ? new Date(lastPktMs).toISOString() : '',
            last_packet_ms: lastPktMs,
            duration_ms: durationMs,
            spi_gen_timestamp_ms: spiGenMs,
            spi_loader_timestamp_ms: spiLoaderMs,
            ingest_delay_ms: ingestDelayMs,
            ingested_at_utc: new Date().toISOString(),
            node: raw.node ? String(raw.node) : '',
            file_id: toStringArray_(raw.fileId),
            packet_pos: Array.isArray(raw.packetPos) ? raw.packetPos : [],
            origin_pcap: extractFirstString_(gnMeta.originFile, null),
            source_type: 'greynoise_swarm_session',
            schema_version: '3.1'
        },
        sensor_persona: {
            sensor_id: extractFirstString_(raw['sensor.id'], gnMeta['sensor.id']),
            sensor_name: extractFirstString_(raw['sensor.name'], gnMeta['sensor.name']),
            profile_id: extractFirstString_(raw['profile.id'], gnMeta['persona.id']),
            profile_name: extractFirstString_(raw['profile.name'], gnMeta['persona.name']),
            workspace_id: extractFirstString_(raw['workspace.id'], gnMeta['workspace.id'])
        },
        network_flow: {
            src_ip: src.ip ? String(src.ip) : '',
            src_port: toNullableNumber_(src.port),
            dst_ip: dst.ip ? String(dst.ip) : '',
            dst_port: toNullableNumber_(dst.port),
            protocols: protocols,
            protocol_cnt: toNullableNumber_(raw.protocolCnt),
            ip_protocol: toNullableNumber_(raw.ipProtocol),
            community_id: net.community_id ? String(net.community_id) : '',
            segment_cnt: toNullableNumber_(raw.segmentCnt),
            swapped: toNullableBoolean_(raw.swapped),
            src_bytes: toNullableNumber_(src.bytes),
            src_packets: toNullableNumber_(src.packets),
            dst_bytes: toNullableNumber_(dst.bytes),
            dst_packets: toNullableNumber_(dst.packets),
            client_bytes: toNullableNumber_(client.bytes),
            server_bytes: toNullableNumber_(server.bytes),
            tot_data_bytes: toNullableNumber_(raw.totDataBytes) !== null ? Number(raw.totDataBytes) : 0,
            bytes_total: toNullableNumber_(net.bytes) !== null ? Number(net.bytes) : 0,
            packets_total: toNullableNumber_(net.packets) !== null ? Number(net.packets) : 0,
            has_payload: hasPayloadData_(raw)
        },
        tcp_fingerprint: tcpFp,
        application_payload: appPayload,
        source_intel: {
            asn: srcMeta.asn ? String(srcMeta.asn) : '',
            org: srcMeta.org ? String(srcMeta.org) : '',
            domain: srcMeta.domain ? String(srcMeta.domain) : '',
            carrier: srcMeta.carrier ? String(srcMeta.carrier) : '',
            datacenter: srcMeta.datacenter ? String(srcMeta.datacenter) : '',
            route: srcMeta.route ? String(srcMeta.route) : '',
            network_type: srcMeta.type ? String(srcMeta.type) : '',
            country: srcMeta.country ? String(srcMeta.country) : '',
            country_code: srcMeta.country_code ? String(srcMeta.country_code) : '',
            region: srcMeta.region ? String(srcMeta.region) : '',
            city: srcMeta.city ? String(srcMeta.city) : '',
            latitude: toNullableNumber_(srcMeta.latitude),
            longitude: toNullableNumber_(srcMeta.longitude),
            rdns: srcMeta.rdns ? String(srcMeta.rdns) : '',
            rdns_parent: srcMeta.rdns_parent ? String(srcMeta.rdns_parent) : '',
            rdns_validated: toNullableBoolean_(srcMeta.rdns_validated),
            is_bot: toNullableBoolean_(srcMeta.is_bot),
            is_vpn: toNullableBoolean_(srcMeta.is_vpn),
            is_tor: toNullableBoolean_(srcMeta.is_tor),
            is_mobile: toNullableBoolean_(srcMeta.is_mobile),
            is_bogon: toNullableBoolean_(raw.isBogon),
            vpn_service: srcMeta.vpn_service ? String(srcMeta.vpn_service) : '',
            url: srcMeta.url ? String(srcMeta.url) : ''
        },
        destination_intel: {
            asn: dstMeta.asn ? String(dstMeta.asn) : '',
            org: dstMeta.org ? String(dstMeta.org) : '',
            country_code: dstMeta.country_code ? String(dstMeta.country_code) : '',
            region: dstMeta.region ? String(dstMeta.region) : '',
            city: dstMeta.city ? String(dstMeta.city) : '',
            route: dstMeta.route ? String(dstMeta.route) : '',
            rdns: dstMeta.rdns ? String(dstMeta.rdns) : ''
        },
        greynoise_enrichment: {
            session_classification: sessionClassification,
            classification: mergedClassification,
            spoofable: toNullableBoolean_(raw.spoofable),
            community_lookup_status: lookup._status ? String(lookup._status) : 'skipped',
            noise: toNullableBoolean_(lookup.noise),
            riot: toNullableBoolean_(lookup.riot),
            riot_name: lookup.name ? String(lookup.name) : '',
            last_seen: lookup.last_seen ? String(lookup.last_seen) : null,
            link: lookup.link ? String(lookup.link) : '',
            message: lookup.message ? String(lookup.message) : ''
        },
        tags_classification: {
            actors: tagInfo.actors,
            tags: tagInfo.tags,
            categories: tagInfo.categories,
            sub_categories: tagInfo.subCategories,
            cves: tagInfo.cves,
            intentions: tagInfo.intentions,
            confidences: tagInfo.confidences,
            tag_details: tagInfo.details
        }
    };
}

function extractTcpFingerprint_(raw) {
    const tcp = (raw.tcp && typeof raw.tcp === 'object') ? raw.tcp : {};
    const tcpseq = (raw.tcpseq && typeof raw.tcpseq === 'object') ? raw.tcpseq : {};
    const flagsObj = (raw.tcpflags && typeof raw.tcpflags === 'object') ? raw.tcpflags : {};

    return {
        tcp_flags_active: extractActiveTcpFlags_(flagsObj),
        tcp_flags_counts: flagsObj,
        ja4t: toStringArray_(tcp.ja4t),
        ja4t_cnt: toNullableNumber_(tcp.ja4tCnt),
        tcp_syn_validated: toNullableBoolean_(raw.tcpSynValidated),
        tcp_syn_ack_validated: toNullableBoolean_(raw.tcpSynAckValidated),
        tcp_seq_src: toNullableNumber_(tcpseq.src),
        tcp_seq_dst: toNullableNumber_(tcpseq.dst),
        src_isn_cnt: toNullableNumber_(raw.srcISNCnt),
        dst_isn_cnt: toNullableNumber_(raw.dstISNCnt),
        src_ttl: Array.isArray(raw.srcTTL) ? raw.srcTTL : [],
        dst_ttl: Array.isArray(raw.dstTTL) ? raw.dstTTL : [],
        src_ttl_cnt: toNullableNumber_(raw.srcTTLCnt),
        dst_ttl_cnt: toNullableNumber_(raw.dstTTLCnt),
        src_rir: raw.srcRIR ? String(raw.srcRIR) : '',
        dst_rir: raw.dstRIR ? String(raw.dstRIR) : ''
    };
}

function extractApplicationPayload_(raw) {
    const h = (raw.http && typeof raw.http === 'object') ? raw.http : {};
    const tls = (raw.tls && typeof raw.tls === 'object') ? raw.tls : {};
    const ssh = (raw.ssh && typeof raw.ssh === 'object') ? raw.ssh : {};
    const dns = (raw.dns && typeof raw.dns === 'object') ? raw.dns : {};

    return {
        http: {
            method: extractFirstString_(h.method, raw['http.method']),
            uri: extractFirstString_(h.uri, raw['http.uri']),
            path: extractFirstString_(h.path, raw['http.path']),
            host: extractFirstString_(h.host, raw['http.host']),
            user_agent: extractFirstString_(h.useragent, raw['http.useragent']),
            status_code: extractFirstString_(h.statuscode, raw['http.statuscode']),
            request_headers: toStringArray_(h.requestHeader || raw['http.requestHeader']),
            response_headers: toStringArray_(h.responseHeader || raw['http.responseHeader']),
            body_sha256: toStringArray_(h.bodyMagic || h.sha256)
        },
        tls: {
            sni: extractFirstString_(tls.srcServerName || tls.sni, raw['tls.sni']),
            ja3: toStringArray_(tls.ja3 || raw['tls.ja3']),
            ja3s: toStringArray_(tls.ja3s || raw['tls.ja3s']),
            ja4: toStringArray_(tls.ja4 || raw['tls.ja4']),
            version: toStringArray_(tls.version || raw['tls.version']),
            cipher: toStringArray_(tls.cipher || raw['tls.cipher'])
        },
        ssh: {
            version: toStringArray_(ssh.ver || ssh.version || raw['ssh.ver']),
            hassh: toStringArray_(ssh.hassh || raw['ssh.hassh']),
            hassh_server: toStringArray_(ssh.hasshServer || raw['ssh.hasshServer'])
        },
        dns: {
            host: toStringArray_(dns.host || raw['dns.host']),
            query_type: toStringArray_(dns.qtype || raw['dns.qtype']),
            ip: toStringArray_(dns.ip || raw['dns.ip'])
        }
    };
}

// ============================================================================
// DRIVE, FOLDER CACHE, GAP LOG & HOURLY JSONL ARCHIVE MANAGEMENT
// ============================================================================

function folderCacheKey_(parentFolder, name) {
    const parentId = parentFolder
        ? (typeof parentFolder.getId === 'function' ? parentFolder.getId() : 'parent')
        : 'ROOT';
    return parentId + '/' + name;
}

function getOrCreateFolder_(parentFolder, name, folderCache) {
    const cacheKey = folderCache ? folderCacheKey_(parentFolder, name) : '';
    if (folderCache && folderCache[cacheKey]) {
        return folderCache[cacheKey];
    }

    const iter = parentFolder ? parentFolder.getFoldersByName(name) : DriveApp.getFoldersByName(name);
    const folder = iter.hasNext()
        ? iter.next()
        : (parentFolder ? parentFolder.createFolder(name) : DriveApp.createFolder(name));

    if (folderCache && folder) {
        folderCache[cacheKey] = folder;
    }
    return folder;
}

function findOrCreateFolder_(parentFolder, name, createIfMissing, folderCache) {
    const cacheKey = folderCache ? folderCacheKey_(parentFolder, name) : '';
    if (folderCache && folderCache[cacheKey]) {
        return folderCache[cacheKey];
    }

    const iter = parentFolder ? parentFolder.getFoldersByName(name) : DriveApp.getFoldersByName(name);
    if (iter.hasNext()) {
        const existing = iter.next();
        if (folderCache) folderCache[cacheKey] = existing;
        return existing;
    }

    if (!createIfMissing) {
        return null;
    }

    const created = parentFolder ? parentFolder.createFolder(name) : DriveApp.createFolder(name);
    if (folderCache && created) {
        folderCache[cacheKey] = created;
    }
    return created;
}

function getHourlyJsonlFile_(baseFolder, hourKey, createFolders, folderCache) {
    // hourKey format: 'YYYY-MM-DD_HH'
    const match = /^(\d{4})-(\d{2})-(\d{2})_(\d{2})$/.exec(String(hourKey || ''));
    if (!match) {
        return { folder: null, file: null, fileName: String(hourKey) + '.jsonl' };
    }

    const year = match[1];
    const month = match[2];
    const day = match[3];
    const fileName = hourKey + '.jsonl';

    const yearFolder = findOrCreateFolder_(baseFolder, year, createFolders, folderCache);
    if (!yearFolder) return { folder: null, file: null, fileName: fileName };

    const monthFolder = findOrCreateFolder_(yearFolder, month, createFolders, folderCache);
    if (!monthFolder) return { folder: null, file: null, fileName: fileName };

    const dayFolder = findOrCreateFolder_(monthFolder, day, createFolders, folderCache);
    if (!dayFolder) return { folder: null, file: null, fileName: fileName };

    const fileIter = dayFolder.getFilesByName(fileName);
    const file = fileIter.hasNext() ? fileIter.next() : null;

    return { folder: dayFolder, file: file, fileName: fileName };
}

function readHourlyJsonlIndex_(baseFolder, hourKey, folderCache) {
    const ref = getHourlyJsonlFile_(baseFolder, hourKey, false, folderCache);
    const ids = {};
    const entries = [];

    if (!ref.file) {
        return {
            ids: ids,
            entries: entries,
            file: null,
            folder: ref.folder,
            fileName: ref.fileName
        };
    }

    const text = ref.file.getBlob().getDataAsString('UTF-8');
    const lines = text.split('\n');

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line) continue;
        try {
            const obj = JSON.parse(line);
            const id = extractEventId_(obj);
            if (id && !ids[id]) {
                ids[id] = true;
                const tsMs = extractEventTimestampMs_(obj);
                entries.push({
                    id: id,
                    tsMs: tsMs !== null ? tsMs : 0,
                    line: line
                });
            }
        } catch (e) {}
    }

    return {
        ids: ids,
        entries: entries,
        file: ref.file,
        folder: ref.folder,
        fileName: ref.fileName
    };
}

function mergeAndWriteHourlyJsonl_(baseFolder, hourKey, newEntries, cachedIndex, folderCache) {
    if (!newEntries || newEntries.length === 0) return;

    const existing = cachedIndex || readHourlyJsonlIndex_(baseFolder, hourKey, folderCache);
    if (!existing.folder) {
        const ref = getHourlyJsonlFile_(baseFolder, hourKey, true, folderCache);
        existing.folder = ref.folder;
        existing.file = ref.file;
        existing.fileName = ref.fileName;
    }

    const merged = existing.entries;
    const seen = existing.ids;
    let addedInMerge = 0;

    for (let i = 0; i < newEntries.length; i++) {
        const item = newEntries[i];
        if (!item || !item.id || !item.line || seen[item.id]) {
            continue;
        }
        seen[item.id] = true;
        merged.push({
            id: item.id,
            tsMs: item.tsMs !== null ? item.tsMs : 0,
            line: item.line
        });
        addedInMerge++;
    }

    if (addedInMerge === 0) return;

    merged.sort(function(a, b) {
        if (a.tsMs !== b.tsMs) return a.tsMs - b.tsMs;
        return a.id < b.id ? -1 : (a.id > b.id ? 1 : 0);
    });

    const content = merged.map(function(x) { return x.line; }).join('\n') + '\n';

    if (existing.file) {
        existing.file.setContent(content);
    } else {
        existing.file = existing.folder.createFile(existing.fileName, content, 'application/x-ndjson');
    }
}

function appendCollectionGaps_(rootFolder, newGaps, folderCache) {
    if (!newGaps || newGaps.length === 0) return 0;

    const reportsFolder = getOrCreateFolder_(rootFolder, CONFIG.REPORTS_FOLDER_NAME, folderCache);
    const fileName = CONFIG.GAPS_LOG_FILENAME || 'collection_gaps.jsonl';
    const fileIter = reportsFolder.getFilesByName(fileName);
    const existingFile = fileIter.hasNext() ? fileIter.next() : null;

    const gapByKey = {};
    const records = [];

    if (existingFile) {
        const text = existingFile.getBlob().getDataAsString('UTF-8');
        const lines = text.split('\n');
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i].trim();
            if (!line) continue;
            try {
                const parsed = JSON.parse(line);
                if (parsed && parsed.start_utc && parsed.end_utc) {
                    const key = parsed.start_utc + '|' + parsed.end_utc;
                    if (!gapByKey[key]) {
                        gapByKey[key] = true;
                        records.push(parsed);
                    }
                }
            } catch (e) {}
        }
    }

    let added = 0;
    for (let j = 0; j < newGaps.length; j++) {
        const g = newGaps[j];
        if (!g || !g.start_utc || !g.end_utc) continue;
        const key = g.start_utc + '|' + g.end_utc;
        if (gapByKey[key]) continue;
        gapByKey[key] = true;
        records.push(g);
        added++;
    }

    if (added === 0) return 0;

    records.sort(function(a, b) {
        if (a.start_utc !== b.start_utc) return a.start_utc < b.start_utc ? -1 : 1;
        return a.end_utc < b.end_utc ? -1 : (a.end_utc > b.end_utc ? 1 : 0);
    });

    const content = records.map(serializeSingleLineJson_).filter(Boolean).join('\n') + '\n';
    if (existingFile) {
        existingFile.setContent(content);
    } else {
        reportsFolder.createFile(fileName, content, 'application/x-ndjson');
    }

    return added;
}

function collectAllHourKeysInFolder_(baseFolder) {
    const keyMap = {};
    scanFolderForHourKeys_(baseFolder, keyMap);
    const keys = Object.keys(keyMap);
    keys.sort();
    return keys;
}

function scanFolderForHourKeys_(folder, keyMap) {
    const files = folder.getFiles();
    while (files.hasNext()) {
        const name = files.next().getName();
        if (/^\d{4}-\d{2}-\d{2}_\d{2}\.jsonl$/.test(name)) {
            keyMap[name.slice(0, 13)] = true;
        }
    }
    const subs = folder.getFolders();
    while (subs.hasNext()) {
        scanFolderForHourKeys_(subs.next(), keyMap);
    }
}

// ============================================================================
// PARSING & UTILITY FUNCTIONS
// ============================================================================

function withScriptLock_(label, fn) {
    const lock = LockService.getScriptLock();
    if (!lock.tryLock(15000)) {
        Logger.log(label + ': previous run is still active, skipping this cycle.');
        return;
    }
    try {
        return fn();
    } catch (err) {
        Logger.log('ERROR (' + label + '): ' + (err && err.message ? err.message : String(err)));
        throw err;
    } finally {
        lock.releaseLock();
    }
}

function parseIsoToMs_(isoStr) {
    if (!isoStr) return null;
    const ms = new Date(isoStr).getTime();
    return isNaN(ms) ? null : ms;
}

function normalizeToEpochMs_(val) {
    if (val === null || val === undefined || val === '') return null;
    if (typeof val === 'number') {
        return val > 100000000000 ? val : val * 1000;
    }
    const str = String(val).trim();
    if (/^\d+(\.\d+)?$/.test(str)) {
        const num = Number(str);
        return num > 100000000000 ? num : num * 1000;
    }
    const d = new Date(str);
    return isNaN(d.getTime()) ? null : d.getTime();
}

function formatHourKeyUtc_(ms) {
    const valid = isNaN(Number(ms)) ? new Date() : new Date(Number(ms));
    return Utilities.formatDate(valid, 'UTC', 'yyyy-MM-dd_HH');
}

function getRecentHourKeysUtc_(lookbackHours) {
    const count = Math.max(1, Number(lookbackHours) || 1);
    const now = Date.now();
    const keys = [];
    const seen = {};
    for (let offset = count - 1; offset >= 0; offset--) {
        const hk = formatHourKeyUtc_(now - offset * 3600000);
        if (!seen[hk]) {
            seen[hk] = true;
            keys.push(hk);
        }
    }
    return keys;
}

function extractEventId_(obj) {
    if (!obj || typeof obj !== 'object') return '';
    if (obj.event_meta && obj.event_meta.event_id) {
        return String(obj.event_meta.event_id).trim();
    }
    const id = obj._id || obj.id || obj.session_id || '';
    return id ? String(id).trim() : '';
}

function extractEventTimestampMs_(obj) {
    if (!obj || typeof obj !== 'object') return null;
    const candidates = [
        obj.event_meta && obj.event_meta.timestamp_utc,
        obj.firstPacket,
        obj['@timestamp'],
        obj.timestamp,
        obj.lastPacket
    ];
    for (let i = 0; i < candidates.length; i++) {
        const ms = normalizeToEpochMs_(candidates[i]);
        if (ms !== null) return ms;
    }
    return null;
}

function extractProfileName_(obj) {
    if (!obj || typeof obj !== 'object') return '';
    if (obj.sensor_persona && obj.sensor_persona.profile_name) {
        return String(obj.sensor_persona.profile_name);
    }
    const gnMeta = (obj.gnMetadata && typeof obj.gnMetadata === 'object') ? obj.gnMetadata : {};
    return extractFirstString_(obj['profile.name'], gnMeta['persona.name']);
}

function isProfileAllowed_(profileName) {
    const lower = String(profileName || '').toLowerCase();

    for (let i = 0; i < CONFIG.EXCLUDE_PROFILES.length; i++) {
        const blocked = String(CONFIG.EXCLUDE_PROFILES[i] || '').toLowerCase();
        if (blocked && lower.indexOf(blocked) !== -1) {
            return false;
        }
    }

    if (CONFIG.INCLUDE_ONLY_PROFILES.length > 0) {
        for (let j = 0; j < CONFIG.INCLUDE_ONLY_PROFILES.length; j++) {
            const allowed = String(CONFIG.INCLUDE_ONLY_PROFILES[j] || '').toLowerCase();
            if (allowed && lower.indexOf(allowed) !== -1) {
                return true;
            }
        }
        return false;
    }

    return true;
}

function hasPayloadData_(obj) {
    if (!obj || typeof obj !== 'object') return false;
    if (Number(obj.totDataBytes) > 0) return true;
    if (obj.client && Number(obj.client.bytes) > 0) return true;
    if (obj.server && Number(obj.server.bytes) > 0) return true;
    if (obj.http && typeof obj.http === 'object' && Object.keys(obj.http).length > 0) return true;
    return false;
}

function serializeSingleLineJson_(obj) {
    try {
        const text = JSON.stringify(obj);
        return text ? text.replace(/\r?\n/g, ' ') : '';
    } catch (e) {
        return '';
    }
}

function extractFirstString_(a, b) {
    if (Array.isArray(a) && a.length > 0 && a[0]) return String(a[0]);
    if (a !== undefined && a !== null && String(a) !== '') return String(a);
    if (Array.isArray(b) && b.length > 0 && b[0]) return String(b[0]);
    if (b !== undefined && b !== null && String(b) !== '') return String(b);
    return '';
}

function toStringArray_(val) {
    if (Array.isArray(val)) {
        return val.filter(function(x) { return x !== null && x !== undefined && String(x) !== ''; }).map(String);
    }
    if (val !== null && val !== undefined && String(val) !== '') {
        return [String(val)];
    }
    return [];
}

function toNullableNumber_(val) {
    if (val === null || val === undefined || val === '') return null;
    const n = Number(val);
    return isNaN(n) ? null : n;
}

function toNullableBoolean_(val) {
    if (val === undefined || val === null || val === '') return null;
    return Boolean(val);
}

function extractActiveTcpFlags_(flagsObj) {
    if (!flagsObj || typeof flagsObj !== 'object') return [];
    const active = [];
    const keys = Object.keys(flagsObj);
    for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (Number(flagsObj[k]) > 0) {
            active.push(String(k).toUpperCase());
        }
    }
    return active;
}

function extractActorsTagsAndCves_(obj) {
    const actors = {};
    const tags = {};
    const categories = {};
    const subCategories = {};
    const cves = {};
    const intentions = {};
    const confidences = {};
    const details = [];
    const detailSeen = {};

    const lists = [obj.gnTagMetadata, obj.tag];
    for (let l = 0; l < lists.length; l++) {
        const arr = lists[l];
        if (!Array.isArray(arr)) continue;
        for (let i = 0; i < arr.length; i++) {
            const item = arr[i];
            if (!item || typeof item !== 'object') continue;

            const key = String(item.id || item.name || i);
            if (!detailSeen[key]) {
                detailSeen[key] = true;
                details.push({
                    id: item.id ? String(item.id) : '',
                    name: item.name ? String(item.name) : '',
                    category: item.category ? String(item.category) : '',
                    sub_category: item.sub_category ? String(item.sub_category) : '',
                    intention: item.intention ? String(item.intention) : '',
                    confidence: item.confidence ? String(item.confidence) : '',
                    official: item.official !== undefined ? Boolean(item.official) : null,
                    cves: toStringArray_(item.cves)
                });
            }

            if (item.name) {
                const name = String(item.name);
                tags[name] = true;
                if (String(item.category || '').toLowerCase() === 'actor') {
                    actors[name] = true;
                }
            }
            if (item.category) categories[String(item.category)] = true;
            if (item.sub_category) subCategories[String(item.sub_category)] = true;
            if (item.intention) intentions[String(item.intention)] = true;
            if (item.confidence) confidences[String(item.confidence)] = true;

            if (Array.isArray(item.cves)) {
                for (let c = 0; c < item.cves.length; c++) {
                    if (item.cves[c]) {
                        cves[String(item.cves[c])] = true;
                    }
                }
            }
        }
    }

    return {
        actors: Object.keys(actors),
        tags: Object.keys(tags),
        categories: Object.keys(categories),
        subCategories: Object.keys(subCategories),
        cves: Object.keys(cves),
        intentions: Object.keys(intentions),
        confidences: Object.keys(confidences),
        details: details
    };
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        CONFIG: CONFIG,
        WATERMARK_PROP_KEY: WATERMARK_PROP_KEY,
        setApiKey: setApiKey,
        testApiKey: testApiKey,
        collectAndEnrich: collectAndEnrich,
        runFullPipeline: runFullPipeline,
        resetWatermark: resetWatermark,
        collectRawSessions: collectRawSessions,
        enrichSessions: enrichSessions,
        enrichFullArchive: enrichFullArchive,
        installTriggers: installTriggers,
        removeTriggers: removeTriggers,
        createIntervalTrigger_: createIntervalTrigger_,
        runRawCollection_: runRawCollection_,
        fetchAllSessionsInWindow_: fetchAllSessionsInWindow_,
        fetchSessionsPageWithPagination_: fetchSessionsPageWithPagination_,
        buildSessionsUrl_: buildSessionsUrl_,
        fetchSessionDetailById_: fetchSessionDetailById_,
        fetchCommunityIpContext_: fetchCommunityIpContext_,
        getCleanApiKey_: getCleanApiKey_,
        executeGreyNoiseGet_: executeGreyNoiseGet_,
        enrichSpecificHourKeys_: enrichSpecificHourKeys_,
        buildUnifiedRecord_: buildUnifiedRecord_,
        extractTcpFingerprint_: extractTcpFingerprint_,
        extractApplicationPayload_: extractApplicationPayload_,
        folderCacheKey_: folderCacheKey_,
        getOrCreateFolder_: getOrCreateFolder_,
        findOrCreateFolder_: findOrCreateFolder_,
        getHourlyJsonlFile_: getHourlyJsonlFile_,
        readHourlyJsonlIndex_: readHourlyJsonlIndex_,
        mergeAndWriteHourlyJsonl_: mergeAndWriteHourlyJsonl_,
        appendCollectionGaps_: appendCollectionGaps_,
        collectAllHourKeysInFolder_: collectAllHourKeysInFolder_,
        scanFolderForHourKeys_: scanFolderForHourKeys_,
        withScriptLock_: withScriptLock_,
        parseIsoToMs_: parseIsoToMs_,
        normalizeToEpochMs_: normalizeToEpochMs_,
        formatHourKeyUtc_: formatHourKeyUtc_,
        getRecentHourKeysUtc_: getRecentHourKeysUtc_,
        extractEventId_: extractEventId_,
        extractEventTimestampMs_: extractEventTimestampMs_,
        extractProfileName_: extractProfileName_,
        isProfileAllowed_: isProfileAllowed_,
        hasPayloadData_: hasPayloadData_,
        serializeSingleLineJson_: serializeSingleLineJson_,
        extractFirstString_: extractFirstString_,
        toStringArray_: toStringArray_,
        toNullableNumber_: toNullableNumber_,
        toNullableBoolean_: toNullableBoolean_,
        extractActiveTcpFlags_: extractActiveTcpFlags_,
        extractActorsTagsAndCves_: extractActorsTagsAndCves_
    };
}
