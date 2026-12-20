/*
 * Echo custom detection: g_M | Capture  ("NVIDIA PROTECTED RESEARCH", report version "research-1")
 * Parses NVIDIA ShadowPlay CaptureCore.log / CaptureCore.old, extracts DVR / protected-content /
 * overlay-session events, correlates protected-content PIDs with process info and emits the
 * NVIDIA PROTECTED RESEARCH report (+ metadata tag tag.nvidia_pc_research).
 * Host API globals: fileSize, readFile, processInfo, metadata, log.
 */
!function () {
  function magicProduct(token, a, b) {
    if ("qN58TuF" === token) return a * b;
  }
  !function () {
    var logPaths, detailSourceRe, logLineRe, errors, fileReports, eventReports, logIndex, eventsDropped, keptEvents, liveProcesses, report, trimIterations, seenPids;
    function parseLogTimestamp(text) {
      var match;
      return (match = new RegExp("^(\\d{1,2}):(\\d{2}):(\\d{2}):(\\d{2})[:.](\\d{3})$", "").exec(text)) ? 1e3 * (60 * (60 * (24 * +match[1] + +match[2]) + +match[3]) + +match[4]) + +match[5] : null;
    }
    function clipText(text, maxLen) {
      return (text = String(null == text ? "" : text).replace(new RegExp("[\\x00\\r\\n]", "g"), " ")).length > maxLen ? text.slice(0, maxLen) + "…" : text;
    }
    function baseName(p) {
      var normalized;
      return (normalized = String(p || "").replace(new RegExp("\\/", "g"), "\\")).slice(normalized.lastIndexOf("\\") + 1);
    }
    function diffMs(a, b) {
      return null === a || null === b ? null : a - b;
    }
    function lastEntryBeforeLine(entries, line) {
      var result, i;
      for (result = null, i = 0; i < entries.length; i++) entries[i].line < line && (result = entries[i]);
      return result;
    }
    for (logPaths = ["C:/ProgramData/NVIDIA Corporation/ShadowPlay/CaptureCore.log", "C:/ProgramData/NVIDIA Corporation/ShadowPlay/CaptureCore.old"], detailSourceRe = new RegExp("^(CNTNR|OVERLAY|HELPR|OSCUI)$", "i"), logLineRe = new RegExp("^\\[([^\\]]+)\\]\\[([A-Z])\\]\\[([^:\\]]+):\\s*(\\d+):\\s*(\\d+)\\]\\s?(.*)$", ""), errors = [], fileReports = [], eventReports = [], logIndex = 0; logIndex < logPaths.length; logIndex++) {
      var logPath, logName, logText, lines, fileReport, sessionsByPid, sessions, isGameByKey, eventBuckets, protectedSignals, protectedRuns, shortNamesByKey, prevDayNum, dayRolloverOffsetMs, lineIdx, processSummaries, summaryIdx, protectedIdx;
      logName = (logPath = logPaths[logIndex]).replace(new RegExp("^.*\\/", ""), "");
      logText = void 0;
      try {
        var logSize;
        if ((logSize = Number(fileSize(logPath)) || 0) <= 0) {
          fileReports.push({
            file: logName,
            present: false
          });
          continue;
        }
        if (logSize > 33554432) {
          errors.push(logName + ": larger than 33554432");
          continue;
        }
        logText = String(readFile(logPath, "utf-8") || "");
      } catch (err) {
        errors.push(logName + ": " + err);
        continue;
      }
      for (fileReport = {
        file: logName,
        bytes: logSize,
        lines: (lines = logText.split("\n")).length,
        firstTime: null,
        lastTime: null,
        driver: {},
        counts: {
          protectedDetails: 0,
          protectedRefresh: 0,
          emptyApp: 0,
          shortNames: 0,
          dvrStart: 0,
          dvrStop: 0,
          irDisable: 0,
          manualCapture: 0,
          epc: 0,
          sessions: 0
        }
      }, sessionsByPid = Object.create(null), sessions = [], isGameByKey = Object.create(null), eventBuckets = {
        dvr: [],
        startDvr: [],
        stopDvr: [],
        irDisable: [],
        manual: [],
        capProc: [],
        fullscreen: [],
        gameStart: [],
        appExit: [],
        epc: [],
        allowed: []
      }, protectedSignals = [], protectedRuns = [], shortNamesByKey = Object.create(null), prevDayNum = null, dayRolloverOffsetMs = 0, lineIdx = 0; lineIdx < lines.length; lineIdx++) {
        var rawLine, lineMatch, moment, sourceName, emitterPid, emitterTid, message, lineNo, driverMatch, protectedRun, shortNameMatch, captureProcMatch, fullscreenMatch, appExitMatch, driverVersionMatch;
        if (91 === (rawLine = lines[lineIdx]).charCodeAt(0)) {
          if (lineMatch = logLineRe.exec(rawLine.replace(new RegExp("\\r$", ""), ""))) {
            if (moment = parseLogTimestamp(lineMatch[1]), sourceName = lineMatch[3], emitterPid = lineMatch[4], emitterTid = lineMatch[5], message = lineMatch[6], lineNo = lineIdx + 1, null !== moment) {
              var dayNum = parseInt(lineMatch[1], 10);
              null !== prevDayNum && dayNum < prevDayNum - 15 && (dayRolloverOffsetMs += magicProduct("qN58TuF", 31, 864e5));
              prevDayNum = dayNum;
              moment += dayRolloverOffsetMs;
            }
            if (null !== moment && (null === fileReport.firstTime && (fileReport.firstTime = lineMatch[1]), fileReport.lastTime = lineMatch[1]), (driverMatch = new RegExp("Driver version ([0-9.]+)", "").exec(message)) && (fileReport.driver[driverMatch[1]] = true), !detailSourceRe.test(sourceName)) {
              var session, gameFlagMatch, uiRedirectMatch, frameSizeMatch, borderlessMatch, flipMatch, surfaceFormatMatch, pendingGameFlag, d3dVersionMatch, profileName, surfaceFormat;
              if ((session = sessionsByPid[emitterPid]) && session.name !== sourceName && (session = null), (gameFlagMatch = new RegExp("isGame:\\s*(\\d)", "").exec(message)) && (isGameByKey[emitterPid + "|" + sourceName] = {
                isGame: +gameFlagMatch[1],
                line: lineNo
              }, session && null === session.exitLine && session.games.push(+gameFlagMatch[1])), 0 === message.indexOf("CreateSession_V2: Proxyshim") && (session && null === session.exitLine || (session = sessionsByPid[emitterPid] = {
                name: sourceName,
                pid: +emitterPid,
                firstLine: lineNo,
                firstT: moment,
                creates: [],
                destroys: [],
                games: [],
                profiles: [],
                slots: [],
                uiRedirect: 0,
                uiFullscreen: 0,
                snapshots: 0,
                frame: null,
                borderless: null,
                flip: null,
                surface: [],
                exitLine: null,
                exitT: null,
                lastT: moment
              }, sessions.push(session)), (pendingGameFlag = isGameByKey[emitterPid + "|" + sourceName]) && session.games.indexOf(pendingGameFlag.isGame) < 0 && session.games.push(pendingGameFlag.isGame), d3dVersionMatch = new RegExp("d3dVersion = (0x[0-9A-Fa-f]+)", "").exec(message), session.creates.push({
                t: moment,
                line: lineNo,
                tid: +emitterTid,
                d3d: d3dVersionMatch ? d3dVersionMatch[1] : null
              }), fileReport.counts.sessions++), !session) continue;
              session.lastT = moment;
              message.indexOf("Profilename =") >= 0 && (profileName = message.split("Profilename =")[1].trim(), session.profiles.indexOf(profileName) < 0 && session.profiles.length < 3 && session.profiles.push(clipText(profileName, 80)));
              message.indexOf("ShimDestroySession") >= 0 && session.destroys.push({
                t: moment,
                line: lineNo
              });
              new RegExp("ManageSlotLifecycle: Slot \\d+ entered", "").test(message) && session.slots.push({
                t: moment,
                line: lineNo
              });
              (uiRedirectMatch = new RegExp("ProcessUIRedirection:.*fullscreen=(\\d)", "").exec(message)) && (session.uiRedirect++, "1" === uiRedirectMatch[1] && session.uiFullscreen++);
              message.indexOf("CProxyOverlayClient::Snapshot") >= 0 && session.snapshots++;
              (frameSizeMatch = new RegExp("FrameWidth x Height = \\[(\\d+)\\] x \\[(\\d+)\\]", "").exec(message)) && (session.frame = frameSizeMatch[1] + "x" + frameSizeMatch[2]);
              (borderlessMatch = new RegExp("bIsBorderlessMode = (\\d)", "").exec(message)) && (session.borderless = +borderlessMatch[1]);
              (flipMatch = new RegExp("bFlip = (\\d)", "").exec(message)) && (session.flip = +flipMatch[1]);
              (surfaceFormatMatch = new RegExp("Surface format set to \\[(\\d+)\\]|uiSurfaceFormat = (\\d+)", "").exec(message)) && session.surface.indexOf(surfaceFormat = +(surfaceFormatMatch[1] || surfaceFormatMatch[2])) < 0 && session.surface.length < 4 && session.surface.push(surfaceFormat);
              continue;
            }
            if (protectedRun = null, message.indexOf("Protected Content is running by PID:") >= 0) {
              var protectedDetailsMatch = new RegExp("Protected Content is running by PID:\\s*(\\d+)(?:\\s+App:(.*))?$", "").exec(message);
              protectedDetailsMatch && (protectedRun = {
                kind: "details",
                pid: +protectedDetailsMatch[1],
                app: clipText((protectedDetailsMatch[2] || "").trim(), 400)
              });
            } else if (message.indexOf("PC is running by PID:") >= 0) {
              var protectedRefreshMatch;
              (protectedRefreshMatch = new RegExp("PC is running by PID:\\s*(\\d+)\\s+App:(.*?)\\s+captureproc:\\s*(\\d+)", "").exec(message)) && (protectedRun = {
                kind: "refresh",
                pid: +protectedRefreshMatch[1],
                app: clipText(protectedRefreshMatch[2].trim(), 400),
                captureproc: +protectedRefreshMatch[3]
              });
            }
            if (protectedRun) {
              protectedRun.t = moment;
              protectedRun.raw = lineMatch[1];
              protectedRun.line = lineNo;
              protectedRun.emitter = {
                pid: +emitterPid,
                tid: +emitterTid
              };
              protectedRun.text = rawLine;
              protectedRun.app || fileReport.counts.emptyApp++;
              fileReport.counts["details" === protectedRun.kind ? "protectedDetails" : "protectedRefresh"]++;
              protectedRuns.push(protectedRun);
              continue;
            }
            if (shortNameMatch = new RegExp("Protected app short name:\\s*(.*)$", "").exec(message)) {
              var shortNameKey;
              fileReport.counts.shortNames++;
              (shortNamesByKey[shortNameKey = lineMatch[1] + "|" + emitterPid + "|" + emitterTid] = shortNamesByKey[shortNameKey] || []).push({
                name: clipText(shortNameMatch[1].trim(), 120),
                line: lineNo,
                text: rawLine
              });
              continue;
            }
            var prevFullscreen, fullscreenInfo, exitedSession;
            new RegExp("NVFBC_ERROR_PROTECTED_CONTENT|uiErrorType\\[121\\]|dwErrorType\\[121\\]|HandleErrorCB: error\\(0x0*79\\)|IsDVRDisableRequired|StopDVRCapture|DisableIR|DVR Active", "").test(message) && protectedSignals.push({
              t: moment,
              line: lineNo,
              pid: +emitterPid,
              tid: +emitterTid,
              kind: new RegExp("NVFBC_ERROR_PROTECTED_CONTENT", "").test(message) ? "grabProtected" : new RegExp("uiErrorType\\[121\\]", "").test(message) ? "handleError121" : new RegExp("dwErrorType\\[121\\]", "").test(message) ? "onError121" : new RegExp("HandleErrorCB", "").test(message) ? "errorCB79" : new RegExp("IsDVRDisableRequired YES", "").test(message) ? "dvrDisableRequired" : new RegExp("IsDVRDisableRequired", "").test(message) ? "dvrDisableCheck" : new RegExp("StopDVRCapture", "").test(message) ? "stopDvr" : new RegExp("DisableIR", "").test(message) ? "irAutoDisable" : new RegExp("DVR Active = true", "").test(message) ? "dvrOn" : "dvrOff",
              text: rawLine
            });
            new RegExp("DVR Active = (true|false)", "").test(message) && eventBuckets.dvr.push({
              t: moment,
              line: lineNo,
              on: new RegExp("true", "").test(message)
            });
            (message.indexOf("StartDVRCapture") >= 0 || message.indexOf("EvaluateAutoDVRStart: Starting") >= 0) && (eventBuckets.startDvr.push({
              t: moment,
              line: lineNo
            }), fileReport.counts.dvrStart++);
            message.indexOf("StopDVRCapture") >= 0 && (eventBuckets.stopDvr.push({
              t: moment,
              line: lineNo
            }), fileReport.counts.dvrStop++);
            message.indexOf("DisableIR") >= 0 && (eventBuckets.irDisable.push({
              t: moment,
              line: lineNo
            }), fileReport.counts.irDisable++);
            message.indexOf("StartManualCapture") >= 0 && (eventBuckets.manual.push({
              t: moment,
              line: lineNo
            }), fileReport.counts.manualCapture++);
            (captureProcMatch = new RegExp("SetCaptureProcess: Capture process changed from (\\d+) to (\\d+)", "").exec(message)) && eventBuckets.capProc.push({
              t: moment,
              line: lineNo,
              from: +captureProcMatch[1],
              to: +captureProcMatch[2]
            });
            (fullscreenMatch = new RegExp("GetFullscreenState: OUT\\([^)]*\\) wxh\\[(\\d+) x (\\d+)\\] process\\[([^\\]]*)\\] dwm\\[(\\d)\\] borderless\\[(\\d)\\] fullscreen\\[(\\d)\\]", "").exec(message)) && (prevFullscreen = eventBuckets.fullscreen[eventBuckets.fullscreen.length - 1], fullscreenInfo = {
              t: moment,
              line: lineNo,
              process: clipText(fullscreenMatch[3], 80),
              size: fullscreenMatch[1] + "x" + fullscreenMatch[2],
              borderless: +fullscreenMatch[5],
              fullscreen: +fullscreenMatch[6]
            }, prevFullscreen && prevFullscreen.process === fullscreenInfo.process && prevFullscreen.borderless === fullscreenInfo.borderless && prevFullscreen.fullscreen === fullscreenInfo.fullscreen || eventBuckets.fullscreen.push(fullscreenInfo));
            message.indexOf("SendGameStartNotification") >= 0 && eventBuckets.gameStart.push({
              t: moment,
              line: lineNo
            });
            (appExitMatch = new RegExp("OnAppExit: Slot\\[\\d+\\] PID\\[(\\d+)\\]", "").exec(message)) && (eventBuckets.appExit.push({
              t: moment,
              line: lineNo,
              pid: +appExitMatch[1]
            }), (exitedSession = sessionsByPid[appExitMatch[1]]) && null === exitedSession.exitLine && (exitedSession.exitLine = lineNo, exitedSession.exitT = moment));
            new RegExp("EPC found|WidevineCDM|IsCaptureAllowed", "").test(message) && (eventBuckets.epc.push({
              t: moment,
              line: lineNo,
              text: clipText(message, 160)
            }), fileReport.counts.epc++);
          }
        } else (driverVersionMatch = new RegExp("Driver version ([0-9.]+)", "").exec(rawLine)) && (fileReport.driver[driverVersionMatch[1]] = true);
      }
      for (processSummaries = Object.create(null), summaryIdx = 0; summaryIdx < sessions.length; summaryIdx++) {
        var procSession, procSummary;
        (procSummary = processSummaries[(procSession = sessions[summaryIdx]).name] = processSummaries[procSession.name] || {
          name: procSession.name,
          pids: 0,
          sessions: 0,
          game: false,
          slot: false
        }).pids++;
        procSummary.sessions += procSession.creates.length;
        procSession.games.indexOf(1) >= 0 && (procSummary.game = true);
        procSession.slots.length && (procSummary.slot = true);
      }
      for (fileReport.processes = Object.keys(processSummaries).map(function (item) {
        return processSummaries[item];
      }).sort(function (item, item2) {
        return item2.sessions - item.sessions;
      }).slice(0, 60), fileReport.driver = Object.keys(fileReport.driver), fileReports.push(fileReport), protectedIdx = 0; protectedIdx < protectedRuns.length; protectedIdx++) {
        var signalEntry, signalMoment, eventReport, shortNameKeyA, sameLineTidCount, chain, rawTexts, signalIdx, offsetFromSignal, fullscreenBefore, capProcBefore, dvrBefore, targetSession, sessionIdx, buildSessionSummary, targetNameLower, nearbySummaries, otherIdx;
        for (signalMoment = (signalEntry = protectedRuns[protectedIdx]).t, eventReport = {
          file: logName,
          line: signalEntry.line,
          time: signalEntry.raw,
          kind: signalEntry.kind,
          pid: signalEntry.pid,
          app: signalEntry.app || "(empty App field)",
          appFile: baseName(signalEntry.app),
          emitter: signalEntry.emitter
        }, void 0 !== signalEntry.captureproc && (eventReport.captureproc = signalEntry.captureproc), shortNameKeyA = signalEntry.raw + "|" + signalEntry.emitter.pid + "|" + signalEntry.emitter.tid, sameLineTidCount = protectedRuns.filter(function (item) {
          return item.raw === signalEntry.raw && item.emitter.tid === signalEntry.emitter.tid;
        }).length, eventReport.shortNames = (shortNamesByKey[shortNameKeyA] || []).map(function (item) {
          return item.name;
        }), eventReport.shortNameUnique = 1 === sameLineTidCount && 1 === eventReport.shortNames.length, chain = {
          grabProtected: 0,
          firstGrabMs: null,
          lastGrabMs: null
        }, rawTexts = [signalEntry.text], (shortNamesByKey[shortNameKeyA] || []).forEach(function (item) {
          rawTexts.push(item.text);
        }), signalIdx = 0; signalIdx < protectedSignals.length; signalIdx++) {
          var deltaMs,
            signal = protectedSignals[signalIdx];
          deltaMs = diffMs(signal.t, signalMoment);
          signal.pid !== signalEntry.emitter.pid || null === deltaMs || Math.abs(deltaMs) > 5e3 || ("grabProtected" === signal.kind ? (chain.grabProtected++, null === chain.firstGrabMs && (chain.firstGrabMs = deltaMs), chain.lastGrabMs = deltaMs) : void 0 === chain[signal.kind] && (chain[signal.kind] = deltaMs, rawTexts.length < 14) && rawTexts.push(signal.text));
        }
        for (eventReport.chain = chain, offsetFromSignal = function (item) {
          return item ? diffMs(item.t, signalMoment) : null;
        }, fullscreenBefore = lastEntryBeforeLine(eventBuckets.fullscreen, signalEntry.line), capProcBefore = lastEntryBeforeLine(eventBuckets.capProc, signalEntry.line), dvrBefore = lastEntryBeforeLine(eventBuckets.dvr, signalEntry.line), eventReport.capture = {
          lastDvrStateBefore: dvrBefore ? dvrBefore.on ? "on" : "off" : null,
          lastDvrStateMs: offsetFromSignal(dvrBefore),
          lastDvrStartMs: offsetFromSignal(lastEntryBeforeLine(eventBuckets.startDvr, signalEntry.line)),
          lastManualCaptureMs: offsetFromSignal(lastEntryBeforeLine(eventBuckets.manual, signalEntry.line)),
          lastIrDisableMs: offsetFromSignal(lastEntryBeforeLine(eventBuckets.irDisable, signalEntry.line)),
          lastGameStartMs: offsetFromSignal(lastEntryBeforeLine(eventBuckets.gameStart, signalEntry.line)),
          foreground: fullscreenBefore ? {
            process: fullscreenBefore.process,
            size: fullscreenBefore.size,
            borderless: fullscreenBefore.borderless,
            fullscreen: fullscreenBefore.fullscreen,
            ms: offsetFromSignal(fullscreenBefore)
          } : null,
          captureProcess: capProcBefore ? {
            from: capProcBefore.from,
            to: capProcBefore.to,
            ms: offsetFromSignal(capProcBefore)
          } : null,
          epc: eventBuckets.epc.filter(function (item) {
            var item2;
            return null !== (item2 = diffMs(item.t, signalMoment)) && item2 <= 0 && item2 > -36e5;
          }).slice(-3).map(function (item) {
            return {
              ms: offsetFromSignal(item),
              text: item.text
            };
          })
        }, targetSession = null, sessionIdx = 0; sessionIdx < sessions.length; sessionIdx++) {
          var candidateSession;
          (candidateSession = sessions[sessionIdx]).pid === signalEntry.pid && candidateSession.firstLine < signalEntry.line && (null === candidateSession.exitLine || candidateSession.exitLine > candidateSession.firstLine) && (targetSession = candidateSession);
        }
        for (buildSessionSummary = function (item, item2) {
          var item3;
          return item3 = {
            name: item.name,
            pid: item.pid,
            firstSessionMs: diffMs(item.firstT, signalMoment),
            lastActivityMs: diffMs(item.lastT, signalMoment),
            sessions: item.creates.length,
            threads: Object.keys(item.creates.reduce(function (item, item2) {
              return item[item2.tid] = 1, item;
            }, {})).length,
            isGame: item.games,
            profile: item.profiles,
            slotEntered: item.slots.length,
            aliveAtEvent: function () {
              var item2, item3;
              return item2 = item.creates.filter(function (item2) {
                return item2.line < signalEntry.line;
              }), item3 = item.destroys.filter(function (item2) {
                return item2.line < signalEntry.line;
              }), !!item2.length && (!item3.length || item3[item3.length - 1].line < item2[item2.length - 1].line);
            }(),
            exitMs: null !== item.exitT ? diffMs(item.exitT, signalMoment) : null
          }, item2 && (item3.creates = item.creates.slice(0, 12).map(function (item) {
            return {
              ms: diffMs(item.t, signalMoment),
              tid: item.tid,
              d3d: item.d3d
            };
          }), item3.destroysMs = item.destroys.slice(0, 12).map(function (item) {
            return diffMs(item.t, signalMoment);
          }), item3.slotsMs = item.slots.slice(0, 6).map(function (item) {
            return diffMs(item.t, signalMoment);
          }), item3.uiRedirect = item.uiRedirect, item3.uiFullscreen = item.uiFullscreen, item3.snapshots = item.snapshots, item3.frame = item.frame, item3.borderless = item.borderless, item3.flip = item.flip, item3.surface = item.surface, item3.nameMatchesApp = !signalEntry.app || baseName(signalEntry.app).toLowerCase().replace(new RegExp("\\.exe$", ""), "") === item.name.toLowerCase()), item3;
        }, eventReport.target = targetSession ? buildSessionSummary(targetSession, true) : null, targetSession && targetSession.creates.forEach(function (item) {
          var item2 = diffMs(item.t, signalMoment);
          null !== item2 && Math.abs(item2) <= 2e3 && rawTexts.length < 14 && rawTexts.push(lines[item.line - 1]);
        }), targetNameLower = targetSession ? targetSession.name.toLowerCase() : baseName(signalEntry.app).toLowerCase().replace(new RegExp("\\.exe$", ""), ""), eventReport.siblings = sessions.filter(function (item) {
          return item !== targetSession && item.name.toLowerCase() === targetNameLower && item.firstLine < signalEntry.line + 2e3;
        }).slice(-8).map(function (item) {
          return buildSessionSummary(item, false);
        }), nearbySummaries = [], otherIdx = 0; otherIdx < sessions.length; otherIdx++) {
          var otherSession, inWindow, otherSummary, nearestSessionMs;
          (otherSession = sessions[otherIdx]) !== targetSession && otherSession.name.toLowerCase() !== targetNameLower && (inWindow = otherSession.creates.some(function (item) {
            var item2 = diffMs(item.t, signalMoment);
            return null !== item2 && item2 >= -6e4 && item2 <= 1e4;
          }) || otherSession.slots.some(function (item) {
            var item2 = diffMs(item.t, signalMoment);
            return null !== item2 && item2 >= -6e4 && item2 <= 1e4;
          }), otherSummary = buildSessionSummary(otherSession, false), (inWindow || otherSummary.aliveAtEvent && null !== otherSummary.lastActivityMs && otherSummary.lastActivityMs >= -6e5) && (nearestSessionMs = null, otherSession.creates.forEach(function (item) {
            var item2 = diffMs(item.t, signalMoment);
            null !== item2 && (null === nearestSessionMs || Math.abs(item2) < Math.abs(nearestSessionMs)) && (nearestSessionMs = item2);
          }), otherSummary.nearestSessionMs = nearestSessionMs, otherSummary.inWindow = inWindow, nearbySummaries.push(otherSummary)));
        }
        nearbySummaries.sort(function (item, item2) {
          return Math.abs(null === item.nearestSessionMs ? 1e15 : item.nearestSessionMs) - Math.abs(null === item2.nearestSessionMs ? 1e15 : item2.nearestSessionMs);
        });
        eventReport.nearbyCount = nearbySummaries.length;
        eventReport.nearby = nearbySummaries.slice(0, 25);
        eventReport.others = protectedRuns.filter(function (item) {
          var item2 = diffMs(item.t, signalMoment);
          return item !== signalEntry && null !== item2 && Math.abs(item2) <= 5e3;
        }).slice(0, 10).map(function (item) {
          return {
            ms: diffMs(item.t, signalMoment),
            pid: item.pid,
            app: item.app || "(empty)",
            kind: item.kind
          };
        });
        eventReport.raw = rawTexts.slice(0, 14).map(function (item) {
          return clipText(item, 260);
        });
        eventReport._order = (0 === logIndex ? 1e12 : 0) + signalEntry.line;
        eventReports.push(eventReport);
      }
    }
    function jsonLength(value) {
      return JSON.stringify(value).length;
    }
    for (eventReports.sort(function (item, item2) {
      return item2._order - item._order;
    }), eventsDropped = Math.max(0, eventReports.length - 40), (keptEvents = eventReports.slice(0, 40)).forEach(function (item) {
      delete item._order;
    }), liveProcesses = {}, "function" == typeof processInfo ? (seenPids = {}, keptEvents.forEach(function (item) {
      seenPids[item.pid] = true;
    }), Object.keys(seenPids).slice(0, 25).forEach(function (item) {
      try {
        var item2, item3, item4;
        if (!(item2 = processInfo(Number(item))) || !item2.name) return;
        item3 = [];
        (item2.modules || []).forEach(function (item) {
          var item2 = String(item && (item.path || item.name) || item);
          !new RegExp("^[a-z]:\\\\windows\\\\", "i").test(item2) && item3.length < 30 && item3.push(clipText(item2, 200));
        });
        item4 = null;
        try {
          var item7;
          item4 = (item7 = processInfo(Number(item2.parent_id))) && item7.name || null;
        } catch (err) {}
        liveProcesses[item] = {
          name: item2.name,
          exe: clipText(item2.exe, 300),
          cmd: clipText(item2.command_line, 300),
          start: item2.start_time,
          parent: item2.parent_id,
          parentName: item4,
          title: clipText(item2.window_title, 120),
          visible: item2.is_visible,
          foreground: item2.is_foreground,
          user: item2.username,
          modules: (item2.modules || []).length,
          nonWindowsModules: item3
        };
      } catch (err) {
        errors.push("processInfo " + item + ": " + err);
      }
    })) : liveProcesses = "processInfo not available", report = {
      version: "research-1",
      files: fileReports,
      eventsTotal: eventReports.length,
      eventsDropped: eventsDropped,
      events: keptEvents,
      live: liveProcesses,
      errors: errors
    }, trimIterations = 0; jsonLength(report) > 44e4 && trimIterations++ < 200;) {
      var trimIdx,
        trimTarget = null;
      for (trimIdx = keptEvents.length - 1; trimIdx >= 0; trimIdx--) if (keptEvents[trimIdx].raw && keptEvents[trimIdx].raw.length) {
        trimTarget = keptEvents[trimIdx];
        break;
      }
      if (trimTarget) trimTarget.raw = [];else {
        for (trimIdx = keptEvents.length - 1; trimIdx >= 0; trimIdx--) if (keptEvents[trimIdx].nearby && keptEvents[trimIdx].nearby.length > 5) {
          trimTarget = keptEvents[trimIdx];
          break;
        }
        if (trimTarget) trimTarget.nearby = trimTarget.nearby.slice(0, 5);else {
          if (!(keptEvents.length > 1)) break;
          keptEvents.pop();
          report.eventsDropped++;
        }
      }
    }
    try {
      eventReports.length && "function" == typeof metadata && metadata("tag.nvidia_pc_research", "1");
    } catch (err) {
      errors.push("metadata: " + err);
    }
    try {
      "function" == typeof log && log("NVIDIA PROTECTED RESEARCH", report);
    } catch (err) {}
  }();
}();
