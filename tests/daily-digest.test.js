'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createGasMockEnv, writeDrivePath } = require('./helpers/gas-mocks');

const digest = require('../daily-digest/Code.gs');

test('sanitizeSheetCell_ neutralizes formula injection payloads and preserves numbers', () => {
    assert.equal(digest.sanitizeSheetCell_('=IMPORTXML("http://example.com","//a")'), '\'=IMPORTXML("http://example.com","//a")');
    assert.equal(digest.sanitizeSheetCell_('=CMD|" /C calc"!A0'), "'=CMD|\" /C calc\"!A0");
    assert.equal(digest.sanitizeSheetCell_('+cmd'), "'+cmd");
    assert.equal(digest.sanitizeSheetCell_('-1+1'), "'-1+1");
    assert.equal(digest.sanitizeSheetCell_('@SUM(A1)'), "'@SUM(A1)");
    assert.equal(digest.sanitizeSheetCell_('   =1+1'), "'   =1+1");
    assert.equal(digest.sanitizeSheetCell_('\t=1+1'), "'\t=1+1");
    assert.equal(digest.sanitizeSheetCell_('  \r\n=1+1'), "'  \r\n=1+1");
    assert.equal(digest.sanitizeSheetCell_('\u0001+cmd'), "'\u0001+cmd");

    // Safe strings and numeric values stay untouched
    assert.equal(digest.sanitizeSheetCell_('Mozilla/5.0'), 'Mozilla/5.0');
    assert.equal(digest.sanitizeSheetCell_('GET /index.html'), 'GET /index.html');
    assert.equal(digest.sanitizeSheetCell_(100), 100);
    assert.equal(digest.sanitizeSheetCell_(0), 0);
    assert.equal(digest.sanitizeSheetCell_(null), '');
});

test('syncInterestingToSheet_ sanitizes untrusted cells and formats text columns as @ without touching numeric columns', () => {
    const env = createGasMockEnv();
    env.install();

    const maliciousEvent = {
        id: 'evt-fi-1',
        tsMs: 1796631262415,
        row: [
            '2026-12-07 08:14:22',
            'evt-fi-1',
            'FUXA-HTTP',
            95,
            '198.51.100.24',
            '1881',
            'EX',
            '-BadASN',
            'malicious',
            '',
            'FUXA',
            '',
            'POST /api/runscript',
            '=IMPORTXML("https://example.net","//a")',
            '64240_2',
            'http, tcp',
            512,
            '',
            '@evil.example.net',
            '2026-12-07T08:14:22.415Z'
        ]
    };

    const info = digest.syncInterestingToSheet_([maliciousEvent], {});
    assert.equal(info.addedCount, 1);
    assert.equal(env.sheetRows.length, 2); // header + 1 row

    const writtenRow = env.sheetRows[1];
    assert.equal(writtenRow[3], 95); // Priority stays JS number
    assert.equal(writtenRow[16], 512); // Data Bytes stays JS number
    assert.equal(writtenRow[7], "'-BadASN");
    assert.equal(writtenRow[13], '\'=IMPORTXML("https://example.net","//a")');
    assert.equal(writtenRow[18], "'@evil.example.net");

    // Verify @ number format applied to text column ranges (1..3, 5..16, 18..20), skipping cols 4 and 17
    const fmtCalls = env.metrics.sheetNumberFormatCalls;
    assert.equal(fmtCalls.length, 3);
    assert.deepEqual(fmtCalls.map(c => [c.col, c.numCols, c.fmt]), [
        [1, 3, '@'],
        [5, 12, '@'],
        [18, 3, '@']
    ]);

    // Duplicate Event ID is skipped on re-sync
    const secondInfo = digest.syncInterestingToSheet_([maliciousEvent], {});
    assert.equal(secondInfo.addedCount, 0);
    assert.equal(env.sheetRows.length, 2);
});

test('classifyInterestingEvent_ separates FUXA-HTTP (95) vs HTTP-WRITE (85) and drops generic false positives', () => {
    // Tightened FUXA_KEYWORDS must NOT treat generic metadatauploader GET as FUXA-HTTP
    const genericGet = digest.classifyInterestingEvent_(
        'unknown',
        [],
        'GET /developmentserver/metadatauploader',
        'GET',
        true
    );
    assert.deepEqual(genericGet, { reason: 'HTTP', priority: 70 });

    // Real FUXA endpoint matches FUXA-HTTP at priority 95
    const fuxaHit = digest.classifyInterestingEvent_(
        'unknown',
        [],
        'POST /api/runscript',
        'POST',
        true
    );
    assert.deepEqual(fuxaHit, { reason: 'FUXA-HTTP', priority: 95 });

    // Non-FUXA POST/PUT/DELETE/PATCH matches HTTP-WRITE at priority 85
    const writeHit = digest.classifyInterestingEvent_(
        'unknown',
        [],
        'POST /wp-login.php',
        'POST',
        true
    );
    assert.deepEqual(writeHit, { reason: 'HTTP-WRITE', priority: 85 });

    const patchHit = digest.classifyInterestingEvent_(
        'malicious',
        [],
        'PATCH /admin/config',
        'PATCH',
        true
    );
    assert.deepEqual(patchHit, { reason: 'HTTP-WRITE', priority: 85 });

    // Non-write GET from malicious IP matches MALICIOUS-HTTP at priority 80
    const malHttp = digest.classifyInterestingEvent_(
        'malicious',
        [],
        'GET /admin.php',
        'GET',
        true
    );
    assert.deepEqual(malHttp, { reason: 'MALICIOUS-HTTP', priority: 80 });

    // Benign scanners are dropped unless CVEs are present
    assert.equal(digest.classifyInterestingEvent_('benign', [], 'GET /', 'GET', true), null);
    assert.deepEqual(
        digest.classifyInterestingEvent_('benign', ['CVE-2026-00001'], 'GET /', 'GET', true),
        { reason: 'CVE', priority: 100 }
    );
});

test('collectDigestAndInteresting_ sorts tags alphabetically for grouping, computes raw/enriched coverage, and alerts on gaps', () => {
    const env = createGasMockEnv();
    env.install();

    const t1 = Date.UTC(2026, 11, 7, 10, 5, 0);
    const t2 = Date.UTC(2026, 11, 7, 10, 15, 0);
    const startMs = Date.UTC(2026, 11, 7, 10, 0, 0);
    const endMs = Date.UTC(2026, 11, 7, 11, 0, 0);

    // 3 unique raw sessions in 01_Raw
    const rawLines = [
        JSON.stringify({ _id: 'ev-1', firstPacket: t1 }),
        JSON.stringify({ _id: 'ev-2', firstPacket: t2 }),
        JSON.stringify({ _id: 'ev-3-missing-enrich', firstPacket: t2 + 1000 })
    ].join('\n') + '\n';
    writeDrivePath(env.rootDrive, ['GreyNoise Swarm Archive', '01_Raw', '2026', '12', '07'], '2026-12-07_10.jsonl', rawLines);

    // 2 enriched sessions in 02_Enriched with reversed tag ordering for the same scanner
    const enriched1 = {
        event_meta: { event_id: 'ev-1', timestamp_utc: new Date(t1).toISOString() },
        network_flow: { src_ip: '198.51.100.24', dst_port: 23, protocols: ['tcp'], tot_data_bytes: 0, has_payload: false },
        greynoise_enrichment: { classification: 'malicious' },
        tags_classification: { tags: ['Mirai TCP Scanner', 'Mirai'], cves: [], actors: ['ActorB', 'ActorA'] },
        source_intel: { country_code: 'EX', asn: 'AS64496', org: 'Example Net' },
        application_payload: { http: {} },
        tcp_fingerprint: { ja4t: ['1024_0_0_0'] }
    };
    const enriched2 = {
        event_meta: { event_id: 'ev-2', timestamp_utc: new Date(t2).toISOString() },
        network_flow: { src_ip: '198.51.100.24', dst_port: 23, protocols: ['tcp'], tot_data_bytes: 0, has_payload: false },
        greynoise_enrichment: { classification: 'malicious' },
        tags_classification: { tags: ['Mirai', 'Mirai TCP Scanner'], cves: [], actors: ['ActorA', 'ActorB'] },
        source_intel: { country_code: 'EX', asn: 'AS64496', org: 'Example Net' },
        application_payload: { http: {} },
        tcp_fingerprint: { ja4t: ['1024_0_0_0'] }
    };
    writeDrivePath(
        env.rootDrive,
        ['GreyNoise Swarm Archive', '02_Enriched', '2026', '12', '07'],
        '2026-12-07_10.jsonl',
        JSON.stringify(enriched1) + '\n' + JSON.stringify(enriched2) + '\n'
    );

    // 1 overlapping gap and 1 non-overlapping gap in 03_Reports/collection_gaps.jsonl
    const gapsLines = [
        JSON.stringify({
            start_utc: '2026-12-07T10:30:00.000Z',
            end_utc: '2026-12-07T10:30:00.100Z',
            got_count: 25,
            reported_total: 40,
            estimated_missing: 15,
            reason: 'min_window_reached'
        }),
        JSON.stringify({
            start_utc: '2026-12-06T01:00:00.000Z',
            end_utc: '2026-12-06T01:00:00.100Z',
            got_count: 25,
            reported_total: 30,
            estimated_missing: 5,
            reason: 'min_window_reached'
        })
    ].join('\n') + '\n';
    writeDrivePath(env.rootDrive, ['GreyNoise Swarm Archive', '03_Reports'], 'collection_gaps.jsonl', gapsLines);

    const stats = digest.collectDigestAndInteresting_(startMs, endMs, {});

    // Reversed tags must merge into 1 notable group with count = 2 and alphabetically sorted tags
    assert.equal(stats.totalNotableGroups, 1);
    assert.equal(stats.topHits[0].count, 2);
    assert.equal(stats.topHits[0].tags, 'Mirai, Mirai TCP Scanner');

    // Raw vs. Enriched coverage
    assert.equal(stats.rawSessionsCount, 3);
    assert.equal(stats.totalSessions, 2);
    assert.equal(stats.missingEnrichmentCount, 1);
    assert.equal(stats.coveragePercent, 66.7);

    // Overlapping collection gap detected
    assert.equal(stats.collectionGaps.length, 1);
    assert.equal(stats.estimatedMissingFromGaps, 15);

    const sheetInfo = { url: 'https://docs.google.com/spreadsheets/d/mock', addedCount: 2, totalRows: 2 };
    const html = digest.buildHtmlEmail_(stats, sheetInfo, '2026-12-07', startMs, endMs, false);
    const plain = digest.buildPlainTextEmail_(stats, sheetInfo, '2026-12-07', startMs, endMs, false);

    assert.match(html, /WARNING: Collection Gaps Detected/);
    assert.match(html, /66\.7%/);
    assert.match(html, /est\. 15 missed sessions/);
    assert.match(plain, /Enrichment coverage: 66\.7% \(2 enriched \/ 3 raw; missing: 1\)/);
    assert.match(plain, /Collection gaps: 1 \(est\. missed: 15\)/);
});

test('installDigestTrigger schedules sendYesterdayDigest and folderCache minimizes Drive lookups', () => {
    const env = createGasMockEnv();
    env.install();

    digest.installDigestTrigger();
    assert.equal(env.createdTriggers.length, 1);
    assert.equal(env.createdTriggers[0].fnName, 'sendYesterdayDigest');

    digest.removeDigestTrigger();
    assert.equal(env.createdTriggers.length, 0);

    // Folder cache reuse check across two hours on the same day
    const folderCache = {};
    writeDrivePath(env.rootDrive, ['GreyNoise Swarm Archive', '02_Enriched', '2026', '12', '07'], '2026-12-07_01.jsonl', '');
    writeDrivePath(env.rootDrive, ['GreyNoise Swarm Archive', '02_Enriched', '2026', '12', '07'], '2026-12-07_02.jsonl', '');

    const root = digest.findFolderByName_(null, 'GreyNoise Swarm Archive', folderCache);
    const enriched = digest.findFolderByName_(root, '02_Enriched', folderCache);
    const callsBeforeFirst = env.metrics.folderGetCalls;
    digest.findHourlyJsonlFile_(enriched, '2026-12-07_01', folderCache);
    const callsAfterFirst = env.metrics.folderGetCalls;
    digest.findHourlyJsonlFile_(enriched, '2026-12-07_02', folderCache);
    const callsAfterSecond = env.metrics.folderGetCalls;

    assert.equal(callsAfterFirst - callsBeforeFirst, 3); // year, month, day queried once
    assert.equal(callsAfterSecond - callsAfterFirst, 0); // 0 folder lookups for second hour on same day
});

test('HTML digest banner renders healthy (green) and pending-enrichment (amber) states accurately', () => {
    const startMs = Date.UTC(2026, 11, 7, 10, 0, 0);
    const endMs = Date.UTC(2026, 11, 7, 11, 0, 0);
    const baseStats = {
        filesRead: 1,
        rawFilesRead: 1,
        hoursExpected: 1,
        totalSessions: 10,
        rawSessionsCount: 10,
        missingEnrichmentCount: 0,
        coveragePercent: 100,
        collectionGaps: [],
        estimatedMissingFromGaps: 0,
        uniqueIpCount: 4,
        payloadEventsCount: 2,
        httpEventsCount: 1,
        interestingHttpCount: 1,
        cveEventsCount: 0,
        botCount: 0,
        vpnCount: 0,
        torCount: 0,
        classCounts: { malicious: 2, benign: 8 },
        reasonBreakdown: [],
        topCves: [],
        topTags: [],
        topActors: [],
        topCountries: [],
        topAsns: [],
        topPorts: [],
        topProfiles: [],
        interestingEvents: [],
        totalNotableGroups: 0,
        topHits: []
    };
    const sheetInfo = { url: 'https://docs.google.com/spreadsheets/d/mock', addedCount: 0, totalRows: 0 };

    const greenHtml = digest.buildHtmlEmail_(baseStats, sheetInfo, '2026-12-07', startMs, endMs, false);
    assert.match(greenHtml, /OK: Lossless Coverage/);
    assert.match(greenHtml, /#ecfdf5/);

    const amberStats = Object.assign({}, baseStats, {
        totalSessions: 8,
        missingEnrichmentCount: 2,
        coveragePercent: 80
    });
    const amberHtml = digest.buildHtmlEmail_(amberStats, sheetInfo, '2026-12-07', startMs, endMs, false);
    assert.match(amberHtml, /NOTICE: Pending Enrichment/);
    assert.match(amberHtml, /#fffbeb/);
});

test('parseTimestampMs_ and getYesterdayBoundsInTimezone_ compute accurate bounds', () => {
    const env = createGasMockEnv();
    env.install();

    assert.equal(digest.parseTimestampMs_(1796631262), 1796631262000);
    assert.equal(digest.parseTimestampMs_(1796631262415), 1796631262415);
    assert.equal(digest.parseTimestampMs_('1796631262'), 1796631262000);
    assert.equal(digest.parseTimestampMs_('2026-12-07T08:14:22.415Z'), 1796631262415);
    assert.equal(digest.parseTimestampMs_(null), null);
    assert.equal(digest.parseTimestampMs_('invalid'), null);

    const utcBounds = digest.getYesterdayBoundsInTimezone_('UTC');
    assert.equal(utcBounds.endMs - utcBounds.startMs, 86400000);
    assert.match(utcBounds.dateLabel, /^\d{4}-\d{2}-\d{2}$/);
    assert.equal(new Date(utcBounds.startMs).toISOString().slice(11), '00:00:00.000Z');

    const helBounds = digest.getYesterdayBoundsInTimezone_('Europe/Helsinki');
    assert.equal(helBounds.endMs > helBounds.startMs, true);
    assert.match(helBounds.dateLabel, /^\d{4}-\d{2}-\d{2}$/);
    const diffHours = (helBounds.endMs - helBounds.startMs) / 3600000;
    assert.equal(diffHours >= 23 && diffHours <= 25, true);
});
