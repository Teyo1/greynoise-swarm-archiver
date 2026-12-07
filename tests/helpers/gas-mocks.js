'use strict';

function createGasMockEnv(options = {}) {
    const props = Object.assign({}, options.initialProps || {});
    const cacheStore = {};
    const logs = [];
    const createdTriggers = [];
    const sentEmails = [];
    const metrics = {
        folderGetCalls: 0,
        fileGetBlobCalls: 0,
        sheetNumberFormatCalls: [],
        sheetSetValuesCalls: [],
        lockAcquireCount: 0,
        urlFetchUrls: []
    };

    let nextId = 1;

    function makeFile(name, initialContent) {
        let content = initialContent || '';
        const id = 'file-' + (nextId++);
        return {
            getId: () => id,
            getName: () => name,
            getBlob: () => ({
                getDataAsString: () => {
                    metrics.fileGetBlobCalls++;
                    return content;
                }
            }),
            setContent: (newContent) => {
                content = String(newContent);
            },
            _readRaw: () => content
        };
    }

    function makeFolder(name) {
        const id = 'folder-' + (nextId++);
        const subfolders = {};
        const files = {};

        function makeIterator(items) {
            let idx = 0;
            return {
                hasNext: () => idx < items.length,
                next: () => items[idx++]
            };
        }

        return {
            getId: () => id,
            getName: () => name,
            getFoldersByName: (targetName) => {
                metrics.folderGetCalls++;
                return makeIterator(subfolders[targetName] ? [subfolders[targetName]] : []);
            },
            createFolder: (targetName) => {
                if (!subfolders[targetName]) {
                    subfolders[targetName] = makeFolder(targetName);
                }
                return subfolders[targetName];
            },
            getFilesByName: (targetName) => makeIterator(files[targetName] ? [files[targetName]] : []),
            createFile: (targetName, content) => {
                const f = makeFile(targetName, content);
                files[targetName] = f;
                return f;
            },
            getFiles: () => makeIterator(Object.values(files)),
            getFolders: () => makeIterator(Object.values(subfolders)),
            _subfolders: subfolders,
            _files: files
        };
    }

    const rootDrive = makeFolder('DRIVE_ROOT');
    const sheetRows = [];
    const sheetObj = {
        getLastRow: () => sheetRows.length,
        getRange: (row, col, numRows, numCols) => ({
            setNumberFormat: (fmt) => {
                metrics.sheetNumberFormatCalls.push({ row, col, numRows, numCols, fmt });
            },
            setValues: (values) => {
                metrics.sheetSetValuesCalls.push({ row, col, numRows, numCols, values });
                for (let r = 0; r < values.length; r++) {
                    sheetRows[row - 1 + r] = values[r].slice();
                }
            },
            getValues: () => {
                const out = [];
                for (let r = 0; r < numRows; r++) {
                    const rowArr = sheetRows[row - 1 + r] || [];
                    const slice = [];
                    for (let c = 0; c < numCols; c++) {
                        slice.push(rowArr[col - 1 + c]);
                    }
                    out.push(slice);
                }
                return out;
            },
            setFontWeight: () => {}
        }),
        setFrozenRows: () => {},
        setName: () => {}
    };

    const spreadsheetObj = {
        getId: () => 'sheet-1',
        getUrl: () => 'https://docs.google.com/spreadsheets/d/mock-sheet-id',
        getSheetByName: () => sheetObj,
        getSheets: () => [sheetObj]
    };

    const fetchHandler = options.fetchHandler || (() => ({
        code: 200,
        text: JSON.stringify({ total: 0, sessions: [] })
    }));

    const globals = {
        Logger: {
            log: (msg) => logs.push(String(msg))
        },
        PropertiesService: {
            getScriptProperties: () => ({
                getProperty: (k) => (Object.prototype.hasOwnProperty.call(props, k) ? props[k] : null),
                setProperty: (k, v) => { props[k] = String(v); },
                deleteProperty: (k) => { delete props[k]; }
            })
        },
        CacheService: {
            getScriptCache: () => ({
                get: (k) => (Object.prototype.hasOwnProperty.call(cacheStore, k) ? cacheStore[k] : null),
                put: (k, v) => { cacheStore[k] = String(v); }
            })
        },
        LockService: {
            getScriptLock: () => ({
                tryLock: () => {
                    metrics.lockAcquireCount++;
                    return true;
                },
                releaseLock: () => {}
            })
        },
        Utilities: {
            sleep: () => {},
            formatDate: (date, tz, fmt) => {
                const d = date instanceof Date ? date : new Date(date);
                const timeZone = tz || 'UTC';
                const parts = {};
                const dtf = new Intl.DateTimeFormat('en-US', {
                    timeZone,
                    year: 'numeric',
                    month: '2-digit',
                    day: '2-digit',
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                    hourCycle: 'h23'
                });
                for (const p of dtf.formatToParts(d)) {
                    parts[p.type] = p.value;
                }
                const ymd = parts.year + '-' + parts.month + '-' + parts.day;
                const hms = parts.hour + ':' + parts.minute + ':' + parts.second;
                if (fmt === 'yyyy-MM-dd_HH') return ymd + '_' + parts.hour;
                if (fmt === 'yyyy-MM-dd HH:mm:ss') return ymd + ' ' + hms;
                if (fmt === 'yyyy-MM-dd HH:mm') return ymd + ' ' + parts.hour + ':' + parts.minute;
                if (fmt === 'MM-dd HH:mm:ss') return parts.month + '-' + parts.day + ' ' + hms;
                if (fmt === 'yyyy-MM-dd') return ymd;
                if (fmt === 'Z') {
                    const offsetParts = new Intl.DateTimeFormat('en-US', {
                        timeZone,
                        timeZoneName: 'longOffset'
                    }).formatToParts(d);
                    const tzName = (offsetParts.find(p => p.type === 'timeZoneName') || {}).value || 'GMT+00:00';
                    const m = /GMT([+-])(\d{2}):(\d{2})/.exec(tzName);
                    return m ? (m[1] + m[2] + m[3]) : '+0000';
                }
                return d.toISOString();
            }
        },
        ScriptApp: {
            getProjectTriggers: () => createdTriggers.slice(),
            deleteTrigger: (t) => {
                const idx = createdTriggers.indexOf(t);
                if (idx >= 0) createdTriggers.splice(idx, 1);
            },
            newTrigger: (fnName) => {
                const trigger = { fnName };
                const builder = {
                    timeBased: () => builder,
                    everyMinutes: (m) => { trigger.everyMinutes = m; return builder; },
                    everyHours: (h) => { trigger.everyHours = h; return builder; },
                    inTimezone: (tz) => { trigger.timezone = tz; return builder; },
                    everyDays: (d) => { trigger.everyDays = d; return builder; },
                    atHour: (h) => { trigger.atHour = h; return builder; },
                    nearMinute: (m) => { trigger.nearMinute = m; return builder; },
                    create: () => {
                        createdTriggers.push(trigger);
                        return trigger;
                    }
                };
                return builder;
            }
        },
        DriveApp: {
            getFoldersByName: (name) => rootDrive.getFoldersByName(name),
            createFolder: (name) => rootDrive.createFolder(name),
            getFileById: () => ({ moveTo: () => {} })
        },
        SpreadsheetApp: {
            openById: () => spreadsheetObj,
            create: () => spreadsheetObj
        },
        MailApp: {
            sendEmail: (payload) => { sentEmails.push(payload); },
            getRemainingDailyQuota: () => 99
        },
        Session: {
            getEffectiveUser: () => ({ getEmail: () => 'operator@example.com' }),
            getActiveUser: () => ({ getEmail: () => 'operator@example.com' })
        },
        UrlFetchApp: {
            fetch: (url, params) => {
                metrics.urlFetchUrls.push(url);
                const res = fetchHandler(url, params);
                return {
                    getResponseCode: () => res.code,
                    getContentText: () => res.text
                };
            }
        }
    };

    function install() {
        Object.assign(globalThis, globals);
    }

    return {
        install,
        globals,
        props,
        logs,
        createdTriggers,
        sentEmails,
        sheetRows,
        rootDrive,
        metrics
    };
}

function writeDrivePath(rootDrive, segments, fileName, content) {
    let curr = rootDrive;
    for (let i = 0; i < segments.length; i++) {
        const seg = segments[i];
        const iter = curr.getFoldersByName(seg);
        curr = iter.hasNext() ? iter.next() : curr.createFolder(seg);
    }
    const fIter = curr.getFilesByName(fileName);
    if (fIter.hasNext()) {
        const f = fIter.next();
        f.setContent(content);
        return f;
    }
    return curr.createFile(fileName, content, 'application/x-ndjson');
}

function readDrivePath(rootDrive, segments, fileName) {
    let curr = rootDrive;
    for (let i = 0; i < segments.length; i++) {
        const iter = curr.getFoldersByName(segments[i]);
        if (!iter.hasNext()) return null;
        curr = iter.next();
    }
    const fIter = curr.getFilesByName(fileName);
    return fIter.hasNext() ? fIter.next()._readRaw() : null;
}

module.exports = {
    createGasMockEnv,
    writeDrivePath,
    readDrivePath
};
