/*
 * Echo custom detection: g_Prefetch
 * Prefetch metadata scoring (CitizenFX/FiveM, Overwolf overlay, DirectX/D3D module signals).
 * Host API globals: walk, prefetch, fileSize, time, lastWrite, log, metadata, platform, currentUserFolder.
 */
(function () {
  var CONFIG = Object.freeze({
    requireGeistDll: false,
    geistDllPath: "C:/Geist.dll",
    prefetchScoreThreshold: 50,
    metadataScoreThreshold: 80,
    prefetchResultWhitelist: Object.freeze({
      "NOTEPAD.EXE": true,
      "NOTEPAD++.EXE": true,
      REDM_CHROMEBROWSER: true,
      "REDM_CHROMEBROWSER.EXE": true,
      REDM_ROSLAUNCHER: true,
      "REDM_ROSLAUNCHER.EXE": true,
      REDM_ROSSERVICE: true,
      "REDM_ROSSERVICE.EXE": true
    }),
    prefetchSignals: Object.freeze([
      { type: "path", value: "\\fivem\\fivem.app\\citizenfx.ini", points: 100, label: "CitizenFX.ini" },
      { type: "name", value: "d3dcompiler_43.dll", points: 20, label: "D3DCompiler_43" },
      { type: "name", value: "d3dx9_43.dll", points: 20, label: "D3DX9_43" },
      { type: "name", value: "d3d11.dll", points: 20, label: "D3D11" },
      { type: "name", value: "dxgi.dll", points: 20, label: "DXGI" },
      { type: "name", value: "d3dx11_43.dll", points: 15, label: "D3DX11_43" },
      { type: "name", value: "d3dx10_43.dll", points: 10, label: "D3DX10_43" },
      { type: "name", value: "d3dcompiler_46.dll", points: 10, label: "D3DCompiler_46" },
      { type: "name", value: "d3dcompiler_47.dll", points: 10, label: "D3DCompiler_47" },
      { type: "name", value: "xinput1_3.dll", points: 5, label: "XInput1_3" },
      { type: "name", value: "xinput1_4.dll", points: 5, label: "XInput1_4" },
      { type: "name", value: "dinput8.dll", points: 3, label: "DInput8" },
      { type: "name", value: "xinput9_1_0.dll", points: 3, label: "XInput9_1_0" },
      { type: "name", value: "d3d9.dll", points: 2, label: "D3D9" },
      { type: "name", value: "opengl32.dll", points: 2, label: "OpenGL32" },
      { type: "name", value: "vulkan-1.dll", points: 2, label: "Vulkan" },
      { type: "name", value: "d3d12.dll", points: 2, label: "D3D12" },
      { type: "name", value: "dwmapi.dll", points: 2, label: "DWMAPI" },
      { type: "name", value: "winmm.dll", points: 2, label: "WinMM" }
    ])
  });

  if (CONFIG.requireGeistDll) {
    try {
      if (Number(fileSize(CONFIG.geistDllPath)) <= 0) return;
    } catch (err) {
      return;
    }
  }

  if (typeof platform === "undefined" || !platform || String(platform).toLowerCase() === "windows") {
    var nowSeconds;
    try {
      nowSeconds = Number(time()) || 0;
    } catch (err) {
      return;
    }

    var debugInfo = {};        // pf alias -> unique module names (recent, unscored)
    var scoredCandidates = {}; // pf alias -> { score, paths | modules }
    var metadataTriggers = {}; // pf alias -> tag description
    var metadataTagged = false;
    var seenPaths = Object.create(null);

    try {
      var walked = walk("C:/Windows/Prefetch", onPrefetchPath);
      if (Array.isArray(walked)) {
        for (var i = 0; i < walked.length; i += 1) onPrefetchPath(walked[i]);
      }
    } catch (err) {
      return;
    }

    if (Object.keys(metadataTriggers).length) log("METADATA TRIGGERS", metadataTriggers);
    if (Object.keys(scoredCandidates).length) log("SCORED PREFETCH CANDIDATES", scoredCandidates);
    log("Debug Prefetch Info:", debugInfo);

    // ---- helpers --------------------------------------------------------

    function isFiveMByFiles(exeName, entryInfo) {
      if (!/^FIVEM\s+\(\d+\)\.EXE$/i.test(String(exeName || ""))) return false;
      var expectedFiles = [
        "\\appdata\\local\\fivem\\fivem.exe",
        "\\appdata\\local\\fivem\\fivem.app\\citizenfx.ini",
        "\\appdata\\local\\fivem\\fivem.app\\botan.dll",
        "\\appdata\\local\\fivem\\fivem.app\\data\\game-storage\\game_files.dat"
      ];
      for (var i = 0; i < expectedFiles.length; i += 1) {
        if (!hasPathEndingWith(entryInfo, expectedFiles[i])) return false;
      }
      return true;
    }

    function isOverwolfOverlayByFiles(exeName, entryInfo) {
      return (
        String(exeName || "").toUpperCase() === "OW-OVERLAY.EXE" &&
        isOverwolfProgramFile(entryInfo, "ow-overlay.exe") &&
        isOverwolfProgramFile(entryInfo, "owclient.dll") &&
        isOverwolfProgramFile(entryInfo, "owutils.dll")
      );
    }

    function isExcludedExe(exeName) {
      var upper = String(exeName || "").toUpperCase();
      return (
        /^FIVEM(?:_|\.|$)/.test(upper) ||
        /^CITIZENFX_UNINSTALL_\d+$/.test(upper) ||
        upper === "CITIZENMP.EXE" ||
        upper === "GTA5.EXE" ||
        upper === "PLAYGTAV.EXE"
      );
    }

    function scoreBySignals(entryInfo) {
      var total = 0;
      var matches = [];
      for (var i = 0; i < CONFIG.prefetchSignals.length; i += 1) {
        var signal = CONFIG.prefetchSignals[i];
        var hit = signal.type === "name" ? entryInfo.names[signal.value] : hasPathEndingWith(entryInfo, signal.value);
        if (hit) {
          total += signal.points;
          matches.push(signal.label + " (+" + signal.points + ")");
        }
      }
      return { score: Math.min(100, total), matches: matches };
    }

    function hasPathEndingWith(entryInfo, suffix) {
      for (var i = 0; i < entryInfo.paths.length; i += 1) {
        if (entryInfo.paths[i].endsWith(suffix)) return true;
      }
      return false;
    }

    function isOverwolfProgramFile(entryInfo, fileName) {
      var suffix = "\\" + String(fileName || "").toLowerCase();
      for (var i = 0; i < entryInfo.paths.length; i += 1) {
        var p = entryInfo.paths[i];
        if (p.indexOf("\\program files (x86)\\overwolf\\") !== -1 && p.endsWith(suffix)) return true;
      }
      return false;
    }

    function buildEntryInfo(filesAccessed) {
      var info = { names: Object.create(null), paths: [] };
      for (var i = 0; i < filesAccessed.length; i += 1) {
        var normalized = String(filesAccessed[i] || "").replace(/\//g, "\\").toLowerCase();
        if (normalized) {
          var segments = normalized.split("\\");
          info.paths.push(normalized);
          info.names[segments[segments.length - 1] || ""] = true;
        }
      }
      return info;
    }

    // ---- prefetch entry processing --------------------------------------

    function onPrefetchPath(filePath) {
      var forwardPath = String(filePath || "").replace(/\\/g, "/");
      var lowerPath = forwardPath.toLowerCase();
      if (!/\.pf$/i.test(forwardPath) || seenPaths[lowerPath]) return;
      seenPaths[lowerPath] = true;

      var parts = forwardPath.split("/");
      var pfAlias = parts[parts.length - 1] || forwardPath;

      try {
        var pf = prefetch(forwardPath);
        if (!pf || typeof pf !== "object") return;

        var accessed = Array.isArray(pf.files_accessed) ? pf.files_accessed : [];
        var modules = [];
        var moduleSeen = Object.create(null);
        for (var i = 0; i < accessed.length; i += 1) {
          var segments = String(accessed[i] || "").replace(/\\/g, "/").split("/");
          var baseName = String(segments[segments.length - 1] || "").toLowerCase();
          if (!baseName || moduleSeen[baseName]) continue;
          moduleSeen[baseName] = true;
          modules.push(baseName);
        }

        var match = /^(.+)-[0-9a-f]{8}\.pf$/i.exec(pfAlias);
        var exeName = match ? match[1].toUpperCase() : "";
        var whitelisted = !!CONFIG.prefetchResultWhitelist[exeName];
        var entryInfo = buildEntryInfo(accessed);

        var isHit = false;
        if (!(isExcludedExe(exeName) || isFiveMByFiles(exeName, entryInfo) || isOverwolfOverlayByFiles(exeName, entryInfo))) {
          var result = scoreBySignals(entryInfo);
          if (result.score >= CONFIG.prefetchScoreThreshold) {
            isHit = true;
            scoredCandidates[pfAlias] =
              result.score >= CONFIG.metadataScoreThreshold
                ? { score: result.score, paths: accessed }
                : { score: result.score, modules: modules };
            if (!whitelisted && result.score >= CONFIG.metadataScoreThreshold) {
              metadataTriggers[pfAlias] =
                "Tag: tag.score_prefetch | Score: " + result.score + "/100 | Threshold: " +
                CONFIG.metadataScoreThreshold + " | Signals: " + result.matches.join(", ");
              if (!metadataTagged) {
                metadataTagged = true;
                try {
                  metadata("tag.score_prefetch", "1");
                } catch (err) {}
              }
            }
          }
        }

        if (!isHit) {
          var lastWriteTime = 0;
          try {
            lastWriteTime = Number(lastWrite(forwardPath)) || 0;
          } catch (err) {
            lastWriteTime = 0;
          }
          var age = nowSeconds - lastWriteTime;
          if (lastWriteTime > 0 && age >= 0 && age < 43200) debugInfo[pfAlias] = modules;
        }
      } catch (err) {}
    }
  }
})();
