'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createGasMockEnv, readDrivePath } = require('./helpers/gas-mocks');

const collector = require('../collector/Code.gs');

test('Script Properties API key management and log redaction', () => {
    const env = createGasMockEnv();
    env.install();

    assert.equal(collector.CONFIG.API_KEY_PROP_NAME, 'GREYNOISE_API_KEY');
    assert.equal(Object.prototype.hasOwnProperty.call(collector.CONFIG, 'API_KEY'), false);
    assert.equal(collector.setApiKey, undefined);

    assert.throws(() => collector.getCleanApiKey_(), /GREYNOISE_API_KEY/);

    env.globals.PropertiesService.getScriptProperties().setProperty('GREYNOISE_API_KEY', 'YOUR_GREYNOISE_API_KEY_HERE');
    assert.throws(() => collector.getCleanApiKey_(), /GREYNOISE_API_KEY/);

    env.globals.PropertiesService.getScriptProperties().setProperty('GREYNOISE_API_KEY', 'gn_mock_secret_value_1234567890');
    assert.equal(collector.getCleanApiKey_(), 'gn_mock_secret_value_1234567890');

    env.globals.UrlFetchApp.fetch = () => ({
        getResponseCode: () => 200,
        getContentText: () => JSON.stringify({ total: 0, sessions: [] })
    });
    collector.testApiKey();

    const joinedLogs = env.logs.join('\n');
    assert.equal(joinedLogs.includes('gn_mock'), false, 'API key prefix must not be logged');
    assert.match(joinedLogs, /API key loaded from Script Properties \(length: 31 chars\)/);
});

test('toNullableBoolean_ and schema v3.1 preserve strict null vs false semantics', () => {
    assert.equal(collector.toNullableBoolean_(undefined), null);
    assert.equal(collector.toNullableBoolean_(null), null);
    assert.equal(collector.toNullableBoolean_(''), null);
    assert.equal(collector.toNullableBoolean_(false), false);
    assert.equal(collector.toNullableBoolean_(true), true);

    const rawEvent = {
        _id: 'evt-null-test',
        firstPacket: 1796631262415,
        lastPacket: 1796631263000,
        source: { ip: '198.51.100.24', port: 50000 },
        destination: { ip: '203.0.113.42', port: 80 },
        classification: 'unknown',
        sourceMetadata: { is_bot: false } // explicit false; others omitted
    };

    // Community lookup skipped (ipContext = null)
    const recSkipped = collector.buildUnifiedRecord_(rawEvent, 'evt-null-test', 1796631262415, null);
    assert.equal(recSkipped.event_meta.schema_version, '3.1');
    assert.equal(recSkipped.greynoise_enrichment.community_lookup_status, 'skipped');
    assert.equal(recSkipped.greynoise_enrichment.riot, null);
    assert.equal(recSkipped.greynoise_enrichment.noise, null);
    assert.equal(recSkipped.greynoise_enrichment.spoofable, null);
    assert.equal(recSkipped.greynoise_enrichment.last_seen, null);
    assert.equal(recSkipped.tcp_fingerprint.tcp_syn_validated, null);
    assert.equal(recSkipped.tcp_fingerprint.tcp_syn_ack_validated, null);
    assert.equal(recSkipped.network_flow.swapped, null);
    assert.equal(recSkipped.source_intel.is_bot, false);
    assert.equal(recSkipped.source_intel.is_vpn, null);
    assert.equal(recSkipped.source_intel.is_tor, null);
    assert.equal(recSkipped.source_intel.is_mobile, null);
    assert.equal(recSkipped.source_intel.is_bogon, null);
    assert.equal(recSkipped.source_intel.rdns_validated, null);

    // Community lookup rate-limited -> strict null values preserved
    const recRateLimited = collector.buildUnifiedRecord_(rawEvent, 'evt-null-test', 1796631262415, {
        _rateLimited: true,
        _status: 'rate_limited'
    });
    assert.equal(recRateLimited.greynoise_enrichment.community_lookup_status, 'rate_limited');
    assert.equal(recRateLimited.greynoise_enrichment.riot, null);
    assert.equal(recRateLimited.greynoise_enrichment.noise, null);
    assert.equal(recRateLimited.greynoise_enrichment.last_seen, null);

    // Community lookup succeeded with explicit booleans
    const recHit = collector.buildUnifiedRecord_(rawEvent, 'evt-null-test', 1796631262415, {
        _status: 'hit',
        noise: true,
        riot: false,
        classification: 'malicious',
        last_seen: '2026-12-07'
    });
    assert.equal(recHit.greynoise_enrichment.riot, false);
    assert.equal(recHit.greynoise_enrichment.noise, true);
    assert.equal(recHit.greynoise_enrichment.last_seen, '2026-12-07');
});

test('Gap tracking records max_depth_reached when MAX_SPLIT_DEPTH is exceeded on large windows', () => {
    const nowMs = Date.now();
    const startMs = nowMs - 60000;
    const origDepth = collector.CONFIG.MAX_SPLIT_DEPTH;
    collector.CONFIG.MAX_SPLIT_DEPTH = 0;

    const env = createGasMockEnv({
        initialProps: { GREYNOISE_API_KEY: 'mock-valid-key' },
        fetchHandler: () => ({
            code: 200,
            text: JSON.stringify({
                total: 99,
                sessions: [{ _id: 'depth-1', firstPacket: startMs + 1000 }]
            })
        })
    });
    env.install();

    try {
        const res = collector.fetchAllSessionsInWindow_(startMs, nowMs, nowMs + 60000);
        assert.equal(res.completed, true);
        assert.equal(res.gaps.length, 1);
        assert.equal(res.gaps[0].reason, 'max_depth_reached');
        assert.equal(res.gaps[0].estimated_missing, 98);
    } finally {
        collector.CONFIG.MAX_SPLIT_DEPTH = origDepth;
    }
});

test('Gap tracking records unsplit burst gaps in 03_Reports/collection_gaps.jsonl and advances watermark', () => {
    const nowMs = Date.now();
    const startMs = nowMs - 200; // 200ms window splits once to 100ms, then hits MIN_SPLIT_WINDOW_MS (100ms)
    let callCounter = 0;

    const env = createGasMockEnv({
        initialProps: {
            GREYNOISE_API_KEY: 'mock-valid-key',
            [collector.WATERMARK_PROP_KEY]: String(startMs)
        },
        fetchHandler: () => {
            callCounter++;
            return {
                code: 200,
                text: JSON.stringify({
                    total: 50,
                    sessions: [{
                        _id: 'burst-sess-' + callCounter,
                        firstPacket: startMs + 5,
                        source: { ip: '198.51.100.24', port: 4444 },
                        destination: { ip: '203.0.113.42', port: 80 }
                    }]
                })
            };
        }
    });
    env.install();

    const origOverlap = collector.CONFIG.OVERLAP_MINUTES;
    collector.CONFIG.OVERLAP_MINUTES = 0;
    try {
        const res = collector.collectRawSessions();
        assert.equal(res.gapsRecorded > 0, true);

        // Watermark must still advance past nowMs (no deadlock)
        const updatedWm = Number(env.props[collector.WATERMARK_PROP_KEY]);
        assert.equal(updatedWm >= startMs, true);

        // Verify collection_gaps.jsonl content & structure
        const gapFile = readDrivePath(
            env.rootDrive,
            ['GreyNoise Swarm Archive', '03_Reports'],
            'collection_gaps.jsonl'
        );
        assert.ok(gapFile, 'collection_gaps.jsonl should be written');
        const gaps = gapFile.trim().split('\n').map(JSON.parse);
        assert.equal(gaps.length, res.gapsWritten);
        assert.ok(gaps[0].start_utc);
        assert.ok(gaps[0].end_utc);
        assert.equal(gaps[0].reported_total, 50);
        assert.equal(gaps[0].estimated_missing, 49);
        assert.equal(gaps[0].reason, 'min_window_reached');

        // Deduplication test: appending the same gaps again adds 0 duplicates
        const rootFolder = env.rootDrive.getFoldersByName('GreyNoise Swarm Archive').next();
        const dedupAdded = collector.appendCollectionGaps_(rootFolder, gaps, {});
        assert.equal(dedupAdded, 0);

        // Gap count included in Logger summary
        assert.match(env.logs.join('\n'), /Collection gaps:/);
    } finally {
        collector.CONFIG.OVERLAP_MINUTES = origOverlap;
    }
});

test('OVERLAP_MINUTES defaults to 20 and mergeAndWriteHourlyJsonl_ uses cachedIndex without re-reading Drive', () => {
    assert.equal(collector.CONFIG.OVERLAP_MINUTES, 20);
    assert.equal(collector.WATERMARK_PROP_KEY, 'GN_SWARM_RAW_WATERMARK_MS_V3');

    const env = createGasMockEnv();
    env.install();

    const folderCache = {};
    const root = collector.getOrCreateFolder_(null, 'GreyNoise Swarm Archive', folderCache);
    const rawFolder = collector.getOrCreateFolder_(root, '01_Raw', folderCache);

    const hourKey = '2026-12-07_10';
    const initialIdx = collector.readHourlyJsonlIndex_(rawFolder, hourKey, folderCache);
    assert.equal(initialIdx.entries.length, 0);

    const readsBefore = env.metrics.fileGetBlobCalls;
    collector.mergeAndWriteHourlyJsonl_(rawFolder, hourKey, [{
        id: 'ev-1',
        tsMs: 1796637600000,
        line: JSON.stringify({ _id: 'ev-1', firstPacket: 1796637600000 })
    }], initialIdx, folderCache);

    // Second merge with the same cachedIndex should not call getBlob() on Drive at all
    collector.mergeAndWriteHourlyJsonl_(rawFolder, hourKey, [{
        id: 'ev-2',
        tsMs: 1796637605000,
        line: JSON.stringify({ _id: 'ev-2', firstPacket: 1796637605000 })
    }], initialIdx, folderCache);

    assert.equal(env.metrics.fileGetBlobCalls, readsBefore);
    assert.equal(initialIdx.entries.length, 2);
    assert.equal(initialIdx.ids['ev-1'], true);
    assert.equal(initialIdx.ids['ev-2'], true);

    const written = readDrivePath(env.rootDrive, ['GreyNoise Swarm Archive', '01_Raw', '2026', '12', '07'], '2026-12-07_10.jsonl');
    assert.equal(written.trim().split('\n').length, 2);
});

test('collectAndEnrich uses a single lock and installTriggers creates one unified trigger', () => {
    const nowMs = Date.now();
    const env = createGasMockEnv({
        initialProps: {
            GREYNOISE_API_KEY: 'mock-valid-key',
            [collector.WATERMARK_PROP_KEY]: String(nowMs - 120000)
        },
        fetchHandler: (url) => {
            if (url.includes('/v3/community/')) {
                return {
                    code: 200,
                    text: JSON.stringify({
                        noise: true,
                        riot: false,
                        classification: 'malicious',
                        last_seen: '2026-12-07'
                    })
                };
            }
            return {
                code: 200,
                text: JSON.stringify({
                    total: 1,
                    sessions: [{
                        _id: 'unified-ev-1',
                        firstPacket: nowMs - 30000,
                        source: { ip: '198.51.100.24', port: 12345 },
                        destination: { ip: '203.0.113.42', port: 1881 },
                        totDataBytes: 42,
                        http: { method: 'POST', uri: '/api/runscript' }
                    }]
                })
            };
        }
    });
    env.install();

    collector.installTriggers();
    assert.equal(env.createdTriggers.length, 1);
    assert.equal(env.createdTriggers[0].fnName, 'collectAndEnrich');
    assert.equal(env.createdTriggers[0].everyMinutes, collector.CONFIG.PIPELINE_POLL_MINUTES);

    collector.collectAndEnrich();
    assert.equal(env.metrics.lockAcquireCount, 1, 'collectAndEnrich must acquire the script lock only once');

    const hourKey = collector.formatHourKeyUtc_(nowMs - 30000);
    const [datePart] = hourKey.split('_');
    const [y, m, d] = datePart.split('-');
    const enrichedContent = readDrivePath(
        env.rootDrive,
        ['GreyNoise Swarm Archive', '02_Enriched', y, m, d],
        hourKey + '.jsonl'
    );
    assert.ok(enrichedContent, 'Enriched JSONL should be created in the same collectAndEnrich run');
    const rec = JSON.parse(enrichedContent.trim());
    assert.equal(rec.event_meta.schema_version, '3.1');
    assert.equal(rec.greynoise_enrichment.classification, 'malicious');

    collector.removeTriggers();
    assert.equal(env.createdTriggers.length, 0);
});

test('normalizeToEpochMs_ converts epoch sec, epoch ms, numeric strings, ISO strings, and null/invalid safely', () => {
    assert.equal(collector.normalizeToEpochMs_(1796631262), 1796631262000);
    assert.equal(collector.normalizeToEpochMs_(1796631262415), 1796631262415);
    assert.equal(collector.normalizeToEpochMs_('1796631262'), 1796631262000);
    assert.equal(collector.normalizeToEpochMs_('1796631262415'), 1796631262415);
    assert.equal(collector.normalizeToEpochMs_('2026-12-07T08:14:22.415Z'), 1796631262415);
    assert.equal(collector.normalizeToEpochMs_(null), null);
    assert.equal(collector.normalizeToEpochMs_(undefined), null);
    assert.equal(collector.normalizeToEpochMs_(''), null);
    assert.equal(collector.normalizeToEpochMs_('not-a-date'), null);
});

test('fetchAllSessionsInWindow_ recursively splits truncated windows to achieve full sub-window capture', () => {
    const startMs = Date.UTC(2026, 11, 7, 10, 0, 0);
    const endMs = startMs + 60000;
    const midMs = startMs + 30000;

    const allEvents = [
        { _id: 'split-1', firstPacket: startMs + 5000 },
        { _id: 'split-2', firstPacket: startMs + 10000 },
        { _id: 'split-3', firstPacket: midMs + 5000 },
        { _id: 'split-4', firstPacket: midMs + 10000 }
    ];

    const env = createGasMockEnv({
        initialProps: { GREYNOISE_API_KEY: 'mock-valid-key' },
        fetchHandler: (url) => {
            const u = new URL(url);
            const wStart = new Date(u.searchParams.get('start_time')).getTime();
            const wEnd = new Date(u.searchParams.get('end_time')).getTime();
            const matching = allEvents.filter(ev => ev.firstPacket >= wStart && ev.firstPacket < wEnd);
            // Simulate API cap of max 2 items per query window
            const returned = matching.slice(0, 2);
            return {
                code: 200,
                text: JSON.stringify({
                    total: matching.length,
                    sessions: returned
                })
            };
        }
    });
    env.install();

    const res = collector.fetchAllSessionsInWindow_(startMs, endMs, Date.now() + 60000);
    assert.equal(res.completed, true);
    assert.equal(res.gaps.length, 0);
    assert.equal(res.apiCalls > 1, true, 'Should split into sub-windows when total > returned');
    const ids = res.sessions.map(s => s._id).sort();
    assert.deepEqual(ids, ['split-1', 'split-2', 'split-3', 'split-4']);
});
