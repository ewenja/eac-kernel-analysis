/*
 * Echo custom detection: g_M | test overlay vidia  ("NVIDIA CHEAT OVERLAY", revision nvidia-cheat-overlay-20261021-04)
 * Analyses CaptureCore.log / CaptureCore.old for overlay sessions (stage markers, graphics level,
 * unknown app / not-a-game / empty profile / d3dVersion / same thread / fast open / burst criteria),
 * links Protected Content entries and reports flagged names, candidates and protected entries.
 * Host API globals: fileSize, readFile, metadata, log, platform.
 */
!function () {
  var logSucceeded, startedAt, report, CONFIG, errorSink, metadataTagged, metadataDetails, timeRe, dateAnchorRe, logHeaderRe, sessionLineRe, protectedContentRe;
  function formatHexValue(value) {
    return "number" == typeof value && isFinite(value) ? "0x" + value.toString(16).toUpperCase() : void 0;
  }
  function applyMetadataTag(tag, detail) {
    var startedAt;
    if (CONFIG.metadataTags[tag] && !metadataTagged[tag]) {
      metadataTagged[tag] = true;
      startedAt = Date.now();
      try {
        metadata(tag, "1");
        metadataDetails[tag] = cleanText(detail || "Triggered").slice(0, 1024);
      } catch (err) {
        recordErrorText("capture", "metadata:" + tag, "Failed to set metadata tag");
      } finally {
        recordPhaseMs("metadataWrites", startedAt);
      }
    }
  }
  function readCaptureSources() {
    var paths, sources, i, loaded;
    for (paths = true === CONFIG.testMode ? CONFIG.testSources.capturePaths : CONFIG.capturePaths, sources = [], i = 0; i < paths.length; i += 1) (loaded = loadCaptureSource(paths[i])) && sources.push(loaded);
    return sources;
  }
  function newTimeState() {
    return {
      previousDay: 0,
      offsetMs: 0
    };
  }
  function createSession(source, name, pid, firstLine, firstRaw, firstMoment) {
    return report.counts.sessions += 1, {
      source: source,
      name: name,
      pid: pid,
      firstLine: firstLine,
      firstRaw: firstRaw,
      lastRaw: firstRaw,
      firstMoment: firstMoment,
      lastMoment: firstMoment,
      markers: 0,
      graphics: 0,
      closed: false,
      computeTid: null,
      computeMoment: null,
      openTid: null,
      openMoment: null,
      openLine: 0,
      uiIndex: null,
      isGame: null,
      isBlacklisted: null,
      isEnableHook: null,
      profileSeen: false,
      profile: "",
      d3dVersion: null,
      rendererVersion: null,
      shadowPlayFlags: null,
      win81: null,
      nagTotal: 0,
      nagAfterOpen: [],
      nagRows: 0,
      rows: [],
      ruleB: false,
      protectedEntry: null
    };
  }
  function parseCaptureLogFile(sourceFile, sourceIndex, analysis) {
    var parseStartedAt, lines, timeState, sessionsByKey, sourceReport, lineIdx, rawLine, lineParts, rawTime, moment, procName, procPid, procTid, message, lineNo, segmentOffsetMs, dateAnchorMatch, yearMonth, existingMonth, protectedMatch, protectedPath, sessionKey, session, isComputeSettings, rowRelevant, uiIndexMatch, isGameMatch, blacklistMatch, enableHookMatch, d3dMatch, rendererMatch, shadowPlayFlagsMatch, profileMatch, win81Match, datedMonthSegments, monthKeys, monthIdx, parseMs;
    for (parseStartedAt = Date.now(), lines = sourceFile.text.split("\n"), report.counts.sourceLines += lines.length, timeState = newTimeState(), sessionsByKey = Object.create(null), sourceReport = {
      path: sourceFile.path,
      index: sourceIndex,
      isCurrent: new RegExp("CaptureCore\\.log$", "i").test(sourceFile.path),
      sessions: [],
      nvfbcErrors: [],
      stopDvr: [],
      protectedEntries: [],
      gameMoments: [],
      months: Object.create(null),
      monthConflicts: Object.create(null),
      dateAnchors: 0
    }, analysis.sources.push(sourceReport), lineIdx = 0; lineIdx < lines.length; lineIdx += 1) if (13 === (rawLine = lines[lineIdx]).charCodeAt(rawLine.length - 1) && (rawLine = rawLine.slice(0, -1)), lineParts = logHeaderRe.exec(rawLine)) {
      if (report.counts.parsedHeaders += 1, null === (moment = parseLogTime(timeState, rawTime = lineParts[1]))) {
        report.counts.unparsedTimes += 1;
        continue;
      }
      procName = lineParts[3];
      procPid = Number(lineParts[4]);
      procTid = Number(lineParts[5]);
      lineNo = lineIdx + 1;
      segmentOffsetMs = timeState.offsetMs;
      -1 !== (message = lineParts[6]).indexOf("|NVFBC|") && (dateAnchorMatch = dateAnchorRe.exec(message)) && Number(dateAnchorMatch[3]) === timeState.previousDay && !sourceReport.monthConflicts[segmentOffsetMs] && (yearMonth = [Number(dateAnchorMatch[1]), Number(dateAnchorMatch[2])], !(existingMonth = sourceReport.months[String(segmentOffsetMs)]) || existingMonth[0] === yearMonth[0] && existingMonth[1] === yearMonth[1] ? (sourceReport.months[String(segmentOffsetMs)] = yearMonth, sourceReport.dateAnchors += 1) : (sourceReport.monthConflicts[segmentOffsetMs] = true, sourceReport.months[String(segmentOffsetMs)] = null));
      -1 !== message.indexOf("NVFBC_ERROR_PROTECTED_CONTENT") && -1 !== message.indexOf("CVideoCapture::Capture") && (sourceReport.nvfbcErrors.push({
        moment: moment,
        line: lineNo,
        text: rawLine.slice(0, 1024)
      }), report.counts.nvfbcProtectedErrors += 1);
      -1 !== message.indexOf("StopDVRCapture") && (sourceReport.stopDvr.push({
        moment: moment,
        line: lineNo,
        text: rawLine.slice(0, 1024)
      }), report.counts.stopDvrLines += 1);
      (protectedMatch = protectedContentRe.exec(message)) && (report.counts.protectedEntries += 1, protectedPath = cleanText(protectedMatch[2]).slice(0, 1024), sourceReport.protectedEntries.push({
        pid: Number(protectedMatch[1]),
        path: protectedPath,
        exe: baseName(protectedPath).toLowerCase(),
        linked: null,
        emitterPid: procPid,
        rawTime: rawTime,
        moment: moment,
        segment: segmentOffsetMs,
        line: lineNo,
        text: rawLine.slice(0, 1024)
      }));
      sessionLineRe.test(message) && (session = sessionsByKey[sessionKey = procName + "|" + procPid], isComputeSettings = -1 !== message.indexOf("CAppSettings::ComputeAppSettings"), session && isComputeSettings && (session.closed || 14 & session.markers) && (session = null), session && session.closed && new RegExp("ShimCreateSession|CreateSession_V2|CProxyOverlayClient::Open", "").test(message) && (session = null), session || ((session = createSession(sourceReport, procName, procPid, lineNo, rawTime, moment)).firstSegment = segmentOffsetMs, sessionsByKey[sessionKey] = session, sourceReport.sessions.push(session), CONFIG.gameProcessPattern.test(procName) && sourceReport.gameMoments.push({
        moment: moment,
        name: procName,
        pid: procPid
      })), session.lastRaw = rawTime, session.lastMoment = moment, session.lastSegment = segmentOffsetMs, rowRelevant = false, isComputeSettings && (session.markers |= 1, session.graphics = Math.max(session.graphics, 1), null === session.computeTid && (session.computeTid = procTid, session.computeMoment = moment), uiIndexMatch = new RegExp("m_uiIndex:\\s*(-?\\d+)", "").exec(message), isGameMatch = new RegExp("isGame:\\s*(\\d+)", "").exec(message), blacklistMatch = new RegExp("isAppBlackListed:\\s*(\\d+)", "").exec(message), enableHookMatch = new RegExp("isEnableHook:\\s*(\\d+)", "").exec(message), uiIndexMatch && (session.uiIndex = Number(uiIndexMatch[1])), isGameMatch && (session.isGame = Number(isGameMatch[1])), blacklistMatch && (session.isBlacklisted = Number(blacklistMatch[1])), enableHookMatch && (session.isEnableHook = Number(enableHookMatch[1])), rowRelevant = true), -1 !== message.indexOf("CShadowPlayProxyShim::ShimCreateSession") && (session.markers |= 2, session.graphics = Math.max(session.graphics, 2), rowRelevant = true), -1 !== message.indexOf("CreateSession_V2") && (session.markers |= 4, session.graphics = Math.max(session.graphics, 2), d3dMatch = new RegExp("d3dVersion\\s*=\\s*(0x[0-9a-f]+|\\d+)", "i").exec(message), rendererMatch = new RegExp("rendererVersion\\s*=\\s*(0x[0-9a-f]+|\\d+)", "i").exec(message), shadowPlayFlagsMatch = new RegExp("shadowPlayFlags\\s*=\\s*(0x[0-9a-f]+|\\d+)", "i").exec(message), profileMatch = new RegExp("\\bProfilename\\s*=\\s?(.*)$", "i").exec(message), d3dMatch && (session.d3dVersion = Number(d3dMatch[1])), rendererMatch && (session.rendererVersion = Number(rendererMatch[1])), shadowPlayFlagsMatch && (session.shadowPlayFlags = Number(shadowPlayFlagsMatch[1])), profileMatch && (session.profileSeen = true, session.profile = cleanText(profileMatch[1]).slice(0, 256)), rowRelevant = true), -1 !== message.indexOf("CProxyOverlayClient::Open") && (session.markers |= 8, session.graphics = Math.max(session.graphics, 2), new RegExp("\\bMMF opened\\b", "i").test(message) && (session.graphics = 3, null === session.openMoment && (session.openMoment = moment, session.openTid = procTid, session.openLine = lineNo)), rowRelevant = true), new RegExp("COverlayApi::CreateOverlay:\\s*hr\\[(?:0|0x0+)\\]", "i").test(message) && (session.graphics = 3, rowRelevant = true), new RegExp("CProxyOverlayClient::(?:ctor|Snapshot)|ShimCreateResource", "").test(message) && (rowRelevant = true), (win81Match = new RegExp("IsWin8pt1OrGreater\\((\\d)\\)", "").exec(message)) && (session.win81 = Number(win81Match[1]), rowRelevant = true), -1 !== message.indexOf("Not a game") && (session.nagTotal += 1, null !== session.openMoment ? session.nagAfterOpen.length < CONFIG.burstNagCount && (session.nagAfterOpen.push(moment - session.openMoment), rowRelevant = true) : session.nagRows < CONFIG.maxNagRowsBeforeOpen && (session.nagRows += 1, rowRelevant = true)), -1 !== message.indexOf("ShimDestroySession") && (session.closed = true, rowRelevant = true), rowRelevant && pushRawLine(session, lineNo, rawLine));
    }
    for (datedMonthSegments = 0, monthKeys = Object.keys(sourceReport.months), monthIdx = 0; monthIdx < monthKeys.length; monthIdx += 1) sourceReport.months[monthKeys[monthIdx]] && (datedMonthSegments += 1);
    report.files[sourceFile.path].dateAnchors = sourceReport.dateAnchors;
    report.files[sourceFile.path].datedMonthSegments = datedMonthSegments;
    report.files[sourceFile.path].monthSegments = timeState.offsetMs / (31 * 864e5) + 1;
    parseMs = recordPhaseMs("parse", parseStartedAt);
    report.files[sourceFile.path].parseMs = parseMs;
    report.files[sourceFile.path].lines = lines.length;
  }
  function isProtectedEntryLinkedTo(protectedEntry, session) {
    var gapMs;
    return session.pid === protectedEntry.pid && (gapMs = Math.abs(session.firstMoment - protectedEntry.moment), protectedEntry.exe ? protectedEntry.exe === exeNameOf(session.name).toLowerCase() && gapMs <= 1e3 * CONFIG.protectedLinkMaxSeconds : gapMs <= 1e3 * CONFIG.protectedEmptyPathLinkSeconds);
  }
  function pickBetterSession(current, candidate) {
    return current ? current.source === candidate.source ? candidate.firstLine >= current.firstLine ? candidate : current : current.source.isCurrent !== candidate.source.isCurrent ? candidate.source.isCurrent ? candidate : current : candidate.source.index < current.source.index ? candidate : current : candidate;
  }
  function elapsedMs(startedAt) {
    var elapsed;
    return (elapsed = Date.now() - startedAt) < 0 ? (report.clockBackwards += 1, 0) : elapsed;
  }
  function recordPhaseMs(phase, startedAt) {
    var elapsed;
    return elapsed = elapsedMs(startedAt), report.phases[phase] = (report.phases[phase] || 0) + elapsed, elapsed;
  }
  function recordErrorText(bucket, key, message) {
    (errorSink[bucket] || errorSink.capture)[cleanText(key || "Unknown")] = cleanText(message || "Unknown error");
  }
  function cleanText(value) {
    return String(null == value ? "" : value).replace(new RegExp("[\\r\\n\\x00]+", "g"), " ").trim();
  }
  function baseName(value) {
    var parts;
    return (parts = cleanText(value).split(new RegExp("[\\\\/]", "")))[parts.length - 1] || "";
  }
  function exeNameOf(name) {
    var text;
    return (text = cleanText(name)) ? new RegExp("\\.(?:exe|dll)$", "i").test(text) ? text : text + ".exe" : "unknown.exe";
  }
  function utf8ByteLength(text) {
    var bytes, i, code;
    if (!new RegExp("[^\\x00-\\x7f]", "").test(text)) return text.length;
    for (bytes = 0, i = 0; i < text.length; i += 1) (code = text.charCodeAt(i)) < 128 ? bytes += 1 : code < 2048 ? bytes += 2 : code >= 55296 && code <= 56319 && i + 1 < text.length ? (bytes += 4, i += 1) : bytes += 3;
    return bytes;
  }
  function loadCaptureSource(path) {
    var fileInfo, startedAt, size, text;
    report.files[path] = fileInfo = {};
    startedAt = Date.now();
    size = 0;
    try {
      size = Number(fileSize(path)) || 0;
    } catch (err) {
      return fileInfo.status = "fileSize failed", null;
    }
    if (fileInfo.bytes = size, size <= 0) return fileInfo.status = "empty or unavailable", null;
    if (size > CONFIG.maxSourceBytes) return fileInfo.status = "exceeds maxSourceBytes", recordErrorText("capture", path, "CaptureCore log exceeds maxSourceBytes"), null;
    try {
      return text = String(readFile(path, "utf-8") || ""), fileInfo.status = "read", fileInfo.readMs = elapsedMs(startedAt), report.counts.sourceBytes += size, report.counts.sourceFiles += 1, {
        path: path,
        text: text
      };
    } catch (err) {
      return fileInfo.status = "readFile failed", recordErrorText("capture", path, "readFile failed"), null;
    }
  }
  function parseLogTime(timeState, rawTime) {
    var m, dayNum;
    return (m = timeRe.exec(rawTime)) ? (dayNum = Number(m[1])) < 1 || dayNum > 31 || Number(m[2]) > 23 || Number(m[3]) > 59 || Number(m[4]) > 59 ? null : (timeState.previousDay && timeState.previousDay - dayNum > 15 && (timeState.offsetMs += 31 * 864e5, report.counts.monthRollovers += 1), timeState.previousDay = dayNum, timeState.offsetMs + 1e3 * (3600 * (24 * dayNum + Number(m[2])) + 60 * Number(m[3]) + Number(m[4])) + Number(m[5])) : null;
  }
  function formatLogTimestamp(rawTime, sourceReport, segment) {
    var m, hms, yearMonth, day;
    return (m = timeRe.exec(rawTime || "")) ? (hms = m[2] + ":" + m[3] + ":" + m[4] + "." + m[5], (yearMonth = sourceReport && sourceReport.months ? sourceReport.months[String(segment)] : null) && (day = Number(m[1]), new Date(Date.UTC(yearMonth[0], yearMonth[1] - 1, day)).getUTCDate() === day) ? ("0" + day).slice(-2) + "." + ("0" + yearMonth[1]).slice(-2) + "." + yearMonth[0] + " " + hms : "Tag " + ("0" + m[1]).slice(-2) + ".??.???? " + hms) : cleanText(rawTime);
  }
  function pushRawLine(session, line, rawLine) {
    session.rows.length >= CONFIG.maxRawLinesPerEntry ? session.rowsOmitted = (session.rowsOmitted || 0) + 1 : session.rows.push([line, rawLine.slice(0, 1024)]);
  }
  function evaluateOverlayCriteria(session) {
    var NvFbXAS, burstMs, openDelayMs, criteria, isOverlay, ruleB;
    ruleB = (isOverlay = (criteria = {
      stage15: 15 === session.markers,
      graphics3: 3 === session.graphics,
      unknownApp: -1 === session.uiIndex,
      notAGame: 0 === session.isGame && session.nagTotal > 0,
      emptyProfile: session.profileSeen && "" === session.profile,
      d3d11: session.d3dVersion === CONFIG.requiredD3dVersion,
      sameThread: null !== session.openTid && null !== session.computeTid && session.openTid === session.computeTid,
      fastOpen: null !== (openDelayMs = null !== session.openMoment && null !== session.computeMoment ? session.openMoment - session.computeMoment : null) && openDelayMs >= 0 && openDelayMs <= CONFIG.maxOpenDelayMs,
      burst: null !== (burstMs = session.nagAfterOpen.length > (NvFbXAS = CONFIG.burstNagCount - 1) ? session.nagAfterOpen[NvFbXAS] : null) && burstMs >= 0 && burstMs <= CONFIG.burstWindowMs,
      protectedContent: false
    }).stage15 && criteria.graphics3) && criteria.unknownApp && criteria.notAGame && criteria.emptyProfile && criteria.d3d11 && criteria.sameThread && criteria.fastOpen;
    session.criteria = criteria;
    session.burstMs = burstMs;
    session.openDelayMs = openDelayMs;
    session.overlay = isOverlay;
    session.ruleB = ruleB;
    session.severity = ruleB ? "MEDIUM" : "";
    isOverlay && (report.counts.overlaySessions += 1);
  }
  function linkProtectedEntries(sourceReport) {
    var entryIdx, protectedEntry, sessionIdx, session, linked, closerThanLinked;
    for (entryIdx = 0; entryIdx < sourceReport.protectedEntries.length; entryIdx += 1) for (protectedEntry = sourceReport.protectedEntries[entryIdx], sessionIdx = 0; sessionIdx < sourceReport.sessions.length; sessionIdx += 1) isProtectedEntryLinkedTo(protectedEntry, session = sourceReport.sessions[sessionIdx]) && (session.overlay && !session.protectedEntry && (session.protectedEntry = protectedEntry, session.criteria.protectedContent = true), session.ruleB && (session.severity = "HIGH"), closerThanLinked = (linked = protectedEntry.linked) && Math.abs(session.firstMoment - protectedEntry.moment) < Math.abs(linked.firstMoment - protectedEntry.moment), !linked || session.ruleB && !linked.ruleB || session.ruleB === linked.ruleB && closerThanLinked) && (protectedEntry.linked = session);
  }
  function nearestGameProximity(session) {
    var gameMoments, anchorMoment, best, i, delta;
    for (gameMoments = session.source.gameMoments, anchorMoment = null !== session.openMoment ? session.openMoment : session.firstMoment, best = null, i = 0; i < gameMoments.length; i += 1) (gameMoments[i].name !== session.name || gameMoments[i].pid !== session.pid) && (delta = Math.abs(gameMoments[i].moment - anchorMoment), null === best || delta < best.delta) && (best = {
      delta: delta,
      name: gameMoments[i].name
    });
    return !best || best.delta > 1e3 * CONFIG.gameProximitySeconds ? null : {
      seconds: Math.round(best.delta / 100) / 10,
      game: exeNameOf(best.name)
    };
  }
  function summarizeDurations(samples, missing, windowMs) {
    var defaultFn, maxAllowed, sorted, summary, i;
    if (defaultFn || (defaultFn = function () {
      module.exports = async (item = () => {
        throw new Error("No redacted path provided");
      }) => {
        const item2 = new Set(process.argv.slice(2));
        if (!item2.has("--version")) {
          if (1 !== item2.size) return false;
          if (!item2.has("-v")) return false;
        }
        return await (async () => void 0 === (await item()) ? " (local)" : "")(), true;
      };
    }), maxAllowed = void 0 === windowMs ? CONFIG.burstWindowMs : windowMs, sorted = samples.slice().sort(function (item, item2) {
      return item - item2;
    }), summary = {
      samples: sorted.length
    }, missing && (summary.missing = missing), !sorted.length) return summary;
    for (summary.min = sorted[0], summary.median = sorted.length % 2 ? sorted[(sorted.length - 1) / 2] : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2, summary.max = sorted[sorted.length - 1], summary.withinWindow = 0, i = 0; i < sorted.length; i += 1) sorted[i] >= 0 && sorted[i] <= maxAllowed && (summary.withinWindow += 1);
    return summary;
  }
  function topCounts(counts, limit) {
    var keys, out, i;
    for (keys = Object.keys(counts).sort(function (item2, item3) {
      return counts[item3] - counts[item2] || (item2 < item3 ? -1 : 1);
    }), out = Object.create(null), i = 0; i < keys.length && i < limit; i += 1) out[keys[i]] = counts[keys[i]];
    return keys.length > limit && (out["(weitere)"] = keys.length - limit), out;
  }
  function rowsToMap(rows) {
    var out, i;
    for (out = Object.create(null), i = 0; i < rows.length; i += 1) out[String(rows[i][0])] = rows[i][1];
    return out;
  }
  function buildSessionReport(session) {
    var proximity, report;
    return proximity = nearestGameProximity(session), report = {
      Source: session.source.path,
      Pid: session.pid,
      firstSeen: formatLogTimestamp(session.firstRaw, session.source, session.firstSegment),
      lastSeen: formatLogTimestamp(session.lastRaw, session.source, session.lastSegment),
      Stage: "Stage " + session.markers + "/15 (Grafik " + session.graphics + "/3)",
      Criteria: session.criteria,
      Evidence: {
        uiIndex: null === session.uiIndex ? void 0 : session.uiIndex,
        isGame: null === session.isGame ? void 0 : session.isGame,
        isAppBlackListed: null === session.isBlacklisted ? void 0 : session.isBlacklisted,
        isEnableHook: null === session.isEnableHook ? void 0 : session.isEnableHook,
        profileName: session.profileSeen ? session.profile || "(leer)" : "(nicht geloggt)",
        d3dVersion: formatHexValue(session.d3dVersion),
        rendererVersion: formatHexValue(session.rendererVersion),
        shadowPlayFlags: formatHexValue(session.shadowPlayFlags),
        openDelayMs: null === session.openDelayMs ? void 0 : session.openDelayMs,
        maxOpenDelayMs: CONFIG.maxOpenDelayMs,
        computeThread: null === session.computeTid ? void 0 : session.computeTid,
        openThread: null === session.openTid ? void 0 : session.openTid,
        notAGameTotal: session.nagTotal,
        notAGameAfterOpenMs: session.nagAfterOpen.slice(),
        burstMs: null === session.burstMs ? "(weniger als " + CONFIG.burstNagCount + " nach Open)" : session.burstMs,
        burstWindowMs: CONFIG.burstWindowMs,
        noManifest: null === session.win81 ? "(nicht geloggt)" : 0 === session.win81,
        nearGame: proximity ? proximity.game + " ±" + proximity.seconds + "s" : "nein (±" + CONFIG.gameProximitySeconds + "s)",
        suspiciousName: CONFIG.suspiciousNamePattern.test(session.name),
        sessionClosed: session.closed
      },
      "raw lines": rowsToMap(session.rows)
    }, session.protectedEntry && (report["Protected Content"] = {
      pid: session.protectedEntry.pid,
      path: session.protectedEntry.path || "(leer)",
      seen: formatLogTimestamp(session.protectedEntry.rawTime, session.source, session.protectedEntry.segment),
      line: session.protectedEntry.line
    }), session.rowsOmitted && (report["Ausgelassene Zeilen (Echo-Loglimit)"] = session.rowsOmitted), report;
  }
  function sanitizeForOutput(value, depth) {
    var isArray, out, keys, i, sanitized;
    if (!(null == value || depth > 20)) {
      if ("string" == typeof value) return value.length ? value : void 0;
      if ("number" == typeof value) return isFinite(value) ? value : void 0;
      if ("boolean" == typeof value) return value;
      if ("object" == typeof value) {
        for (out = (isArray = Array.isArray(value)) ? [] : Object.create(null), keys = Object.keys(value), i = 0; i < keys.length; i += 1) void 0 !== (sanitized = sanitizeForOutput(value[keys[i]], depth + 1)) && (isArray ? out.push(sanitized) : out[keys[i]] = sanitized);
        return isArray || Object.keys(out).length ? out : void 0;
      }
    }
  }
  function logReport(label, value) {
    var sanitized;
    try {
      return void 0 === (sanitized = sanitizeForOutput(value, 0)) && (sanitized = {
        info: "keine Daten"
      }), "NVIDIA CHEAT OVERLAY" === label && (report.counts.outputBytes = utf8ByteLength(JSON.stringify(sanitized))), log(label, sanitized), true;
    } catch (err) {
      return recordErrorText("capture", "output:" + label, "log failed"), false;
    }
  }
  logSucceeded = Object.create(null);
  startedAt = Date.now();
  report = {
    status: "running",
    activePhase: "gate",
    clock: "Date.now (wall clock)",
    unit: "ms",
    clockBackwards: 0,
    phases: Object.create(null),
    files: Object.create(null),
    counts: {
      sourceBytes: 0,
      sourceFiles: 0,
      sourceLines: 0,
      parsedHeaders: 0,
      sessions: 0,
      overlaySessions: 0,
      highSessions: 0,
      mediumSessions: 0,
      protectedEntries: 0,
      nvfbcProtectedErrors: 0,
      stopDvrLines: 0,
      unparsedTimes: 0,
      monthRollovers: 0
    }
  };
  CONFIG = Object.freeze({
    testMode: false,
    testSources: Object.freeze({
      capturePaths: Object.freeze(["C:/Users/tobia/OneDrive/Dokumente/Analyse/Analyse DUMPS/Maurice/Test/CaptureCore.log", "C:/Users/tobia/OneDrive/Dokumente/Analyse/Analyse DUMPS/Maurice/Test/CaptureCore.old"])
    }),
    requireGeistDll: false,
    geistDllPath: "C:/Geist.dll",
    capturePaths: Object.freeze(["C:/ProgramData/NVIDIA Corporation/ShadowPlay/CaptureCore.log", "C:/ProgramData/NVIDIA Corporation/ShadowPlay/CaptureCore.old"]),
    maxSourceBytes: 33554432,
    requiredD3dVersion: 182,
    burstNagCount: 3,
    burstWindowMs: 100,
    maxOpenDelayMs: 1e3,
    gameProximitySeconds: 600,
    protectedContextSeconds: 5,
    protectedStopSeconds: 30,
    protectedAloneSeverity: "",
    protectedLinkMaxSeconds: 86400,
    protectedEmptyPathLinkSeconds: 3600,
    maxFlaggedNames: 64,
    maxPidsPerName: 24,
    maxRawLinesPerEntry: 40,
    maxNagRowsBeforeOpen: 2,
    maxBurstSamplesPerName: 512,
    maxProtectedEntries: 32,
    maxCandidateNames: 96,
    maxOutputBytes: 45e4,
    gameProcessPattern: new RegExp("^(?:FiveM|FiveM_.*GTAProcess|GTA5|GTA5_Enhanced|PlayGTAV|GTAVLauncher|RDR2|ragemp_v|altv)$", "i"),
    suspiciousNamePattern: new RegExp("overlay|hijack|inject|cheat|aimbot|external|method\\d|\\.old-\\d+", "i"),
    devPathPattern: new RegExp("\\\\(?:source|repos)\\\\|\\\\(?:x64|x86|Win32|ARM64)\\\\(?:Release|Debug)\\\\|\\\\(?:build|out|cmake-build-[^\\\\]+)\\\\", "i"),
    metadataTags: Object.freeze({
      "tag.nvidia_cheat_overlay_HIGH": true,
      "tag.nvidia_cheat_overlay_MEDIUM": true,
      "tag.nvidia_cheat_overlay_protected": true
    })
  });
  errorSink = {
    capture: Object.create(null),
    execution: Object.create(null)
  };
  metadataTagged = Object.create(null);
  metadataDetails = Object.create(null);
  timeRe = new RegExp("^(\\d{1,2}):(\\d{2}):(\\d{2}):(\\d{2})[:.](\\d{3})$", "");
  dateAnchorRe = new RegExp("(\\d{4})-(\\d{2})-(\\d{2}) \\d{2}:\\d{2}:\\d{2}\\.\\d{3}\\|NVFBC\\|", "");
  logHeaderRe = new RegExp("^\\[([^\\]]+)\\]\\[([^\\]]*)\\]\\[([^:\\]]+):\\s*(\\d+):\\s*(\\d+)\\]\\s?(.*)$", "");
  sessionLineRe = new RegExp("CAppSettings::ComputeAppSettings|CShadowPlayProxyShim::ShimCreateSession|CreateSession_V2|CProxyOverlayClient::|Not a game|COverlayApi::CreateOverlay|CCursorCompose::CCursorCompose|ShimDestroySession|ShimCreateResource", "");
  protectedContentRe = new RegExp("Protected Content is running by PID:\\s*(\\d+)\\s+App:\\s*(.*)$", "i");
  try {
    !function (gateStartedAt, geistOk, sourceReadStartedAt, sources, analysis, sourceIdx, evaluateStartedAt, output, logStartedAt, logOk) {
      if (gateStartedAt = Date.now(), "undefined" != typeof platform && "windows" !== String(platform).toLowerCase()) return report.status = "skipped: non-Windows", void recordPhaseMs("gate", gateStartedAt);
      if (geistOk = function () {
        if (!CONFIG.requireGeistDll) return true;
        try {
          return Number(fileSize(CONFIG.geistDllPath)) > 0;
        } catch (err) {
          return recordErrorText("execution", "Geist.dll gate", "fileSize failed"), false;
        }
      }(), recordPhaseMs("gate", gateStartedAt), geistOk) {
        if (report.activePhase = "sourceRead", sourceReadStartedAt = Date.now(), sources = readCaptureSources(), recordPhaseMs("sourceRead", sourceReadStartedAt), !sources.length) return report.status = "no readable CaptureCore logs", void (report.activePhase = "finished");
        for (report.activePhase = "parse", analysis = {
          sources: [],
          protectedResults: []
        }, sourceIdx = 0; sourceIdx < sources.length; sourceIdx += 1) {
          parseCaptureLogFile(sources[sourceIdx], sourceIdx, analysis);
          sources[sourceIdx].text = "";
        }
        report.activePhase = "evaluate";
        evaluateStartedAt = Date.now();
        output = function (analysis, output, flaggedByName, sourceIdx, sourceReport, sessionIdx, sourceIdx2, sourceReport2, sessionIdx2, session, nameLower, nameStats, criteriaNames, criteriaIdx, d3dKey, profileKey, sortedNames, flaggedCount, candidateCount, nameIdx, stats, latestFlaggedSession, pids, flaggedEntry, protectedCount, sourceIdx3, protectedSource, protectedIdx, protectedEntry, linkedSession, linkedRuleB, isDevPath, protectedName, rawLines, contextMs, stopWindowMs, nvfbcErrorCount, errorIdx, nvfbcError, stopDvrObserved, stopIdx, stopEntry, severity, JJLWcl, protectedResult, protectedKey, outputBytes, flaggedKeys, rawLineBlocksDropped, dropIdx, latestReport) {
          for (output = {
            Flagged: Object.create(null),
            ProtectedContent: Object.create(null),
            Candidates: Object.create(null)
          }, flaggedByName = Object.create(null), sourceIdx = 0; sourceIdx < analysis.sources.length; sourceIdx += 1) {
            for (sourceReport = analysis.sources[sourceIdx], sessionIdx = 0; sessionIdx < sourceReport.sessions.length; sessionIdx += 1) evaluateOverlayCriteria(sourceReport.sessions[sessionIdx]);
            linkProtectedEntries(sourceReport);
          }
          for (sourceIdx2 = 0; sourceIdx2 < analysis.sources.length; sourceIdx2 += 1) for (sourceReport2 = analysis.sources[sourceIdx2], sessionIdx2 = 0; sessionIdx2 < sourceReport2.sessions.length; sessionIdx2 += 1) {
            if ("HIGH" === (session = sourceReport2.sessions[sessionIdx2]).severity && (report.counts.highSessions += 1), "MEDIUM" === session.severity && (report.counts.mediumSessions += 1), nameLower = session.name.toLowerCase(), (nameStats = flaggedByName[nameLower]) || (nameStats = flaggedByName[nameLower] = {
              name: exeNameOf(session.name),
              total: 0,
              overlay: 0,
              high: 0,
              medium: 0,
              pass: {
                unknownApp: 0,
                notAGame: 0,
                emptyProfile: 0,
                d3d11: 0,
                sameThread: 0,
                fastOpen: 0,
                burst: 0,
                protectedContent: 0
              },
              pids: Object.create(null),
              latestHigh: null,
              latestMedium: null,
              latestOverlay: null,
              burstOverlay: [],
              burstFlagged: [],
              openDelays: [],
              burstMissing: 0,
              threads: {
                same: 0,
                different: 0,
                unknown: 0
              },
              d3d: Object.create(null),
              profiles: Object.create(null),
              manifest: {
                yes: 0,
                no: 0,
                unknown: 0
              },
              nearGame: 0
            }), nameStats.total += 1, session.overlay) {
              for (nameStats.overlay += 1, criteriaNames = Object.keys(nameStats.pass), criteriaIdx = 0; criteriaIdx < criteriaNames.length; criteriaIdx += 1) session.criteria[criteriaNames[criteriaIdx]] && (nameStats.pass[criteriaNames[criteriaIdx]] += 1);
              nameStats.latestOverlay = pickBetterSession(nameStats.latestOverlay, session);
              null !== session.openDelayMs && nameStats.openDelays.length < CONFIG.maxBurstSamplesPerName && nameStats.openDelays.push(session.openDelayMs);
              null === session.burstMs ? nameStats.burstMissing += 1 : nameStats.burstOverlay.length < CONFIG.maxBurstSamplesPerName && nameStats.burstOverlay.push(session.burstMs);
              null === session.openTid || null === session.computeTid ? nameStats.threads.unknown += 1 : session.openTid === session.computeTid ? nameStats.threads.same += 1 : nameStats.threads.different += 1;
              d3dKey = formatHexValue(session.d3dVersion) || "(nicht geloggt)";
              nameStats.d3d[d3dKey] = (nameStats.d3d[d3dKey] || 0) + 1;
              nameStats.profiles[profileKey = session.profileSeen ? session.profile || "(leer)" : "(nicht geloggt)"] = (nameStats.profiles[profileKey] || 0) + 1;
              null === session.win81 ? nameStats.manifest.unknown += 1 : 0 === session.win81 ? nameStats.manifest.no += 1 : nameStats.manifest.yes += 1;
              nearestGameProximity(session) && (nameStats.nearGame += 1);
            }
            session.severity && null !== session.burstMs && nameStats.burstFlagged.length < CONFIG.maxBurstSamplesPerName && nameStats.burstFlagged.push(session.burstMs);
            "HIGH" === session.severity && (nameStats.high += 1, nameStats.latestHigh = pickBetterSession(nameStats.latestHigh, session));
            "MEDIUM" === session.severity && (nameStats.medium += 1, nameStats.latestMedium = pickBetterSession(nameStats.latestMedium, session));
            session.severity && (nameStats.pids[String(session.pid)] = true);
          }
          for (sortedNames = Object.keys(flaggedByName).sort(function (item3, item4) {
            var item7,
              item6 = flaggedByName[item3];
            return (item7 = flaggedByName[item4]).high - item6.high || item7.medium - item6.medium || (item3 < item4 ? -1 : 1);
          }), flaggedCount = 0, candidateCount = 0, nameIdx = 0; nameIdx < sortedNames.length; nameIdx += 1) {
            (stats = flaggedByName[sortedNames[nameIdx]]).overlay && candidateCount < CONFIG.maxCandidateNames ? (candidateCount += 1, output.Candidates[stats.name] = {
              sessions: stats.total,
              overlaySessions: stats.overlay,
              high: stats.high,
              medium: stats.medium,
              passOfOverlaySessions: stats.pass,
              burstMs: summarizeDurations(stats.burstOverlay, stats.burstMissing),
              openDelayMs: summarizeDurations(stats.openDelays, 0, CONFIG.maxOpenDelayMs),
              openThread: stats.threads,
              d3dVersions: stats.d3d,
              profiles: topCounts(stats.profiles, 8),
              noManifest: stats.manifest,
              nearGameSessions: stats.nearGame,
              latestOverlay: stats.latestOverlay ? "PID " + stats.latestOverlay.pid + " " + formatLogTimestamp(stats.latestOverlay.firstRaw, stats.latestOverlay.source, stats.latestOverlay.firstSegment) : void 0
            }) : stats.overlay && (analysis.candidatesOmitted = (analysis.candidatesOmitted || 0) + 1);
            (latestFlaggedSession = stats.latestHigh || stats.latestMedium) && (flaggedCount >= CONFIG.maxFlaggedNames ? analysis.flaggedOmitted = (analysis.flaggedOmitted || 0) + 1 : (flaggedCount += 1, pids = Object.keys(stats.pids).map(Number).sort(function (item3, item4) {
              return item3 - item4;
            }), flaggedEntry = {
              Severity: stats.high ? "HIGH" : "MEDIUM",
              Rule: stats.high ? "A+B: Overlay-Session + Protected Content (gleiche PID)" : "B: Overlay-Session ohne Protected Content",
              Sessions: {
                total: stats.total,
                overlay: stats.overlay,
                high: stats.high,
                medium: stats.medium
              },
              Pids: pids.slice(0, CONFIG.maxPidsPerName),
              BurstMsFlaggedSessions: summarizeDurations(stats.burstFlagged, 0),
              Latest: buildSessionReport(latestFlaggedSession)
            }, pids.length > CONFIG.maxPidsPerName && (flaggedEntry.PidsOmitted = pids.length - CONFIG.maxPidsPerName), output.Flagged[stats.name] = flaggedEntry));
          }
          for (protectedCount = 0, sourceIdx3 = 0; sourceIdx3 < analysis.sources.length; sourceIdx3 += 1) for (protectedSource = analysis.sources[sourceIdx3], protectedIdx = 0; protectedIdx < protectedSource.protectedEntries.length; protectedIdx += 1) if (protectedEntry = protectedSource.protectedEntries[protectedIdx], protectedCount >= CONFIG.maxProtectedEntries) analysis.protectedOmitted = (analysis.protectedOmitted || 0) + 1;else {
            for (linkedRuleB = !!(linkedSession = protectedEntry.linked) && linkedSession.ruleB, isDevPath = !!protectedEntry.path && CONFIG.devPathPattern.test(protectedEntry.path.replace(new RegExp("\\/", "g"), "\\")), protectedName = protectedEntry.path ? baseName(protectedEntry.path) : linkedSession ? exeNameOf(linkedSession.name) : "unknown.exe", rawLines = [], contextMs = 1e3 * CONFIG.protectedContextSeconds, stopWindowMs = 1e3 * CONFIG.protectedStopSeconds, nvfbcErrorCount = 0, errorIdx = 0; errorIdx < protectedSource.nvfbcErrors.length; errorIdx += 1) {
              nvfbcError = protectedSource.nvfbcErrors[errorIdx];
              Math.abs(nvfbcError.moment - protectedEntry.moment) > contextMs || (nvfbcErrorCount += 1, rawLines.length < 5 && rawLines.push([nvfbcError.line, nvfbcError.text]));
            }
            for (rawLines.push([protectedEntry.line, protectedEntry.text]), stopDvrObserved = false, stopIdx = 0; stopIdx < protectedSource.stopDvr.length; stopIdx += 1) if ((stopEntry = protectedSource.stopDvr[stopIdx]).moment >= protectedEntry.moment - contextMs && stopEntry.moment - protectedEntry.moment <= stopWindowMs) {
              stopDvrObserved = true;
              rawLines.push([stopEntry.line, stopEntry.text]);
              break;
            }
            (protectedResult = {
              Severity: (severity = linkedRuleB ? "HIGH" : CONFIG.protectedAloneSeverity) || "INFO",
              Rule: linkedRuleB ? "A+B: Protected Content + Overlay-Session (gleiche PID)" : "A: Protected Content ohne Overlay-Session (Hinweis)",
              pid: protectedEntry.pid,
              "melder Pid": protectedEntry.emitterPid,
              path: protectedEntry.path || "(leer)",
              devPath: isDevPath,
              seen: formatLogTimestamp(protectedEntry.rawTime, protectedSource, protectedEntry.segment),
              nvfbcProtectedErrors: nvfbcErrorCount,
              stopDvrCaptureObserved: stopDvrObserved,
              Source: protectedSource.path,
              "raw lines": rowsToMap(rawLines)
            }).linkedSession = linkedSession ? {
              name: exeNameOf(linkedSession.name),
              pid: linkedSession.pid,
              firstSeen: formatLogTimestamp(linkedSession.firstRaw, protectedSource, linkedSession.firstSegment),
              stage: "Stage " + linkedSession.markers + "/15 (Grafik " + linkedSession.graphics + "/3)",
              ruleB: linkedSession.severity || "nein"
            } : protectedEntry.exe ? "keine Session mit dieser PID und diesem Namen im selben Log" : "keine Session mit dieser PID innerhalb " + CONFIG.protectedEmptyPathLinkSeconds + " s im selben Log";
            output.ProtectedContent[protectedKey = "PID " + protectedEntry.pid + " | " + protectedName] && (protectedKey += " | Zeile " + protectedEntry.line);
            output.ProtectedContent[protectedKey] = protectedResult;
            analysis.protectedResults.push({
              severity: severity,
              devPath: isDevPath,
              linkedRuleB: linkedRuleB,
              name: protectedName,
              pid: protectedEntry.pid,
              path: protectedEntry.path
            });
            protectedCount += 1;
          }
          for (outputBytes = utf8ByteLength(JSON.stringify(output)), rawLineBlocksDropped = 0, dropIdx = (flaggedKeys = Object.keys(output.Flagged)).length - 1; dropIdx >= 0 && outputBytes > CONFIG.maxOutputBytes; dropIdx -= 1) (latestReport = output.Flagged[flaggedKeys[dropIdx]].Latest)["raw lines"] && (outputBytes -= utf8ByteLength(JSON.stringify(latestReport["raw lines"])), delete latestReport["raw lines"], latestReport["raw lines entfernt (Ausgabelimit)"] = true, rawLineBlocksDropped += 1);
          return report.counts.rawLineBlocksDropped = rawLineBlocksDropped, report.counts.constructedOutputBytes = outputBytes, report.counts.flaggedNames = Object.keys(output.Flagged).length, report.counts.candidateNames = Object.keys(output.Candidates).length, report.counts.flaggedOmitted = analysis.flaggedOmitted || 0, report.counts.candidatesOmitted = analysis.candidatesOmitted || 0, report.counts.protectedOmitted = analysis.protectedOmitted || 0, analysis.output = output, output;
        }(analysis);
        recordPhaseMs("evaluateAndBuild", evaluateStartedAt);
        report.activePhase = "log";
        logStartedAt = Date.now();
        logOk = logReport("NVIDIA CHEAT OVERLAY", output);
        recordPhaseMs("log", logStartedAt);
        report.activePhase = "metadata";
        logOk && function (analysis) {
          var output, highLines, mediumLines, flaggedNames, flaggedIdx, flagged, protectedContent, protectedLines, protectedIdx, protectedResult, protectedDesc;
          for (output = analysis.output, highLines = [], mediumLines = [], flaggedNames = Object.keys(output.Flagged), flaggedIdx = 0; flaggedIdx < flaggedNames.length; flaggedIdx += 1) ("HIGH" === (flagged = output.Flagged[flaggedNames[flaggedIdx]]).Severity ? highLines : mediumLines).push(flaggedNames[flaggedIdx] + " PID=" + flagged.Latest.Pid + " (" + flagged.Rule + ", " + flagged.Sessions.high + " HIGH/" + flagged.Sessions.medium + " MEDIUM Sessions, openDelay=" + flagged.Latest.Evidence.openDelayMs + "ms, burst=" + flagged.Latest.Evidence.burstMs + "ms" + ((protectedContent = flagged.Latest["Protected Content"]) ? ", Protected=" + protectedContent.path : "") + ")");
          for (protectedLines = [], protectedIdx = 0; protectedIdx < analysis.protectedResults.length; protectedIdx += 1) {
            protectedLines.push(protectedDesc = (protectedResult = analysis.protectedResults[protectedIdx]).name + " PID=" + protectedResult.pid + " Path=" + (protectedResult.path || "(leer)"));
            protectedResult.linkedRuleB || ("HIGH" === protectedResult.severity ? highLines.push("Protected Content: " + protectedDesc) : "MEDIUM" === protectedResult.severity && mediumLines.push("Protected Content: " + protectedDesc));
          }
          highLines.length && applyMetadataTag("tag.nvidia_cheat_overlay_HIGH", "Who: " + highLines.join(" | "));
          mediumLines.length && applyMetadataTag("tag.nvidia_cheat_overlay_MEDIUM", "Who: " + mediumLines.join(" | "));
          protectedLines.length && applyMetadataTag("tag.nvidia_cheat_overlay_protected", protectedLines.join(" | "));
        }(analysis);
        report.status = logOk ? "complete" : "output failed";
        logOk && (Object.keys(errorSink.capture).length || Object.keys(errorSink.execution).length) && (report.status = "complete with errors");
        report.activePhase = "finished";
      } else report.status = "skipped: Geist.dll gate";
    }();
  } catch (err) {
    report.status = "failed";
    recordErrorText("execution", "unhandled", cleanText(err && err.stack || err).slice(0, 512));
  } finally {
    report.revision = "nvidia-cheat-overlay-20261021-04";
    report.rules = {
      B_MEDIUM: "Stage 15/15 + Grafik 3/3 + m_uiIndex -1 + isGame 0 + 'Not a game' + Profil leer + d3dVersion " + (formatHexValue(CONFIG.requiredD3dVersion) + " + Open auf ComputeAppSettings-Thread + MMF opened <= ") + CONFIG.maxOpenDelayMs + " ms nach ComputeAppSettings",
      AB_HIGH: "B_MEDIUM + Protected Content mit gleicher PID und gleichem Namen (ohne Pfad: gleiche PID <= " + CONFIG.protectedEmptyPathLinkSeconds + " s) im selben Log",
      A: "Protected Content ohne Overlay-Session: " + (CONFIG.protectedAloneSeverity || "nur Hinweis (tag.nvidia_cheat_overlay_protected)"),
      evidence: CONFIG.burstNagCount + ". 'Not a game' <= " + CONFIG.burstWindowMs + " ms nach 'MMF opened' (burst), noManifest, nearGame, suspiciousName, devPath"
    };
    report.errors = errorSink;
    report.metadata = metadataDetails;
    report.counts.errors = Object.keys(errorSink.capture).length + Object.keys(errorSink.execution).length;
    report.totalMs = elapsedMs(startedAt);
    report.timingNote = "total excludes final debug serialization/logging; 0 ms is below clock resolution";
    logReport("NVIDIA CHEAT OVERLAY DEBUG", report);
  }
}();
