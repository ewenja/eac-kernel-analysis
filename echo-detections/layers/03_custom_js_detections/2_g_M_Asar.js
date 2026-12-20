/*
 * Echo custom detection: g_M | Asar  ("DISCORD JS SCAN")
 * Scans Discord / DiscordPTB / DiscordCanary / DiscordDevelopment installations for modified
 * app.asar index files, extra JS files and resources/app overrides, plus Discord client mods
 * (BetterDiscord, Vencord) and cheat modules loaded into Discord processes.
 * Host API globals: subDirs, walk, base, fileSize, readFile, lastWrite, sha1, time, processIDs,
 * processInfo, metadata, log, platform.
 */
(function () {
  if (!(typeof platform === "undefined" || !platform || String(platform).toLowerCase() === "windows")) return;

  const DETECTION = "DISCORD JS SCAN";
  const MAX_FILE_SIZE = 5242880;       // 5 MB
  const EXTRA_JS_LARGE = 51200;        // 50 KB: larger extra_js files use the reduced pattern list
  const TIME_BUDGET_SECONDS = 90;

  // ---- regexes ------------------------------------------------------------

  const CORE_ASAR_INLINE_RE = /module\.exports\s*=\s*require\s*\(\s*['"]\.\/core\.asar['"]\s*\)/;
  const CORE_ASAR_EXACT_RE = /^\s*module\.exports\s*=\s*require\s*\(\s*['"]\.\/core\.asar['"]\s*\)\s*;?\s*$/;
  const ANY_ASAR_EXACT_RE = /^\s*module\.exports\s*=\s*require\s*\(\s*['"]\.\/[a-zA-Z0-9_.-]+\.asar['"]\s*\)\s*;?\s*$/;
  const MODULE_NAME_RE = /\/modules\/([^\/]+)\//i;

  const ALL_PATTERNS = [
    [/require\s*\(\s*['"][A-Z]:/i, "Externer Require"],
    [/https?:\/\//i, "HTTP-URL"],
    [/\beval\s*\(/i, "eval()"],
    [/\bBuffer\b/, "Buffer-Op"],
    [/VirtualAlloc|WriteProcessMemory|ReadProcessMemory|GetProcAddress|LoadLibrary|CreateThread|OpenProcess|CreateRemoteThread|NtReadVirtualMemory|NtWriteVirtualMemory|DeviceIoControl|SetWindowsHookEx/i, "Native-API"],
    [/\.token|mtoken|discord.*storage|leveldb/i, "Token-Zugriff"],
    [/api\/webhooks\//i, "Webhook"],
    [/child_process/, "Child-Process"],
    [/atob|btoa|FromBase64|fromCharCode/i, "Encoding"],
    [/require\s*\(\s*['"](?:fs|net|http|https|os)['"]\)/, "Stdlib-Import"],
    [/\bkoffi\b|\bffi[-_]?napi\b|\bref[-_]?napi\b|\bsbffi\b|\bfastcall\b|\bffi\b/i, "FFI-Modul"],
    [/\bedge-js\b|\belectron-edge\b|\bedge_coreclr\b|\bedge_nativeclr\b/i, "CLR-Bruecke"],
    [/\bmemoryjs\b/i, "Speicher-Modul"],
    [/process\.dlopen\s*\(/i, "DLL-Laden"],
    [/\brobotjs\b|\bnut-js\b|\b@nut-tree\b/i, "Eingabe-Automation"],
    [/\\\\\.\\pipe\\/i, "Named-Pipe"],
    [/(?:\\x[0-9a-f]{2}){4,}|(?:\\u[0-9a-f]{4}){3,}/i, "Obfuskation"],
    [/discord(?:app)?\.com\/api/i, "Discord-API"],
    [/CryptUnprotect|crypt32/i, "DPAPI"],
    [/HKLM|HKCU|RegOpenKey/i, "Registry"],
    [/FindWindow|GetAsyncKeyState/i, "Window-API"],
    [/EtwEvent|NtTrace/i, "ETW-Patch"],
    [/\.exe['"]?\s*\)/, "EXE-Referenz"],
    [/WebSocket|XMLHttpRequest|\.send\s*\(/i, "Netzwerk-IO"]
  ];

  // A finding is reported only when at least one "high severity" pattern matched.
  const HIGH_SEVERITY = {
    "Native-API": true, "FFI-Modul": true, "Window-API": true, "ETW-Patch": true, "CLR-Bruecke": true,
    "Speicher-Modul": true, "DLL-Laden": true, "Eingabe-Automation": true, "Named-Pipe": true
  };
  const SECONDARY = {
    "Stdlib-Import": true, "Buffer-Op": true, "Netzwerk-IO": true, "HTTP-URL": true, "Child-Process": true,
    "Discord-API": true, "Registry": true, "Encoding": true, "EXE-Referenz": true
  };

  // Reduced pattern list for large extra_js files: drop SECONDARY and a few noisy labels.
  const EXTRA_JS_PATTERNS = ALL_PATTERNS.filter(([, label]) =>
    !SECONDARY[label] && label !== "Token-Zugriff" && label !== "ETW-Patch" && label !== "eval()" && label !== "Obfuskation"
  );

  const PROCESS_MODULE_RE = /koffi|ffi[-_]?napi|ffi_bindings|ref[-_]?napi|ref\.node|sbffi|fastcall|edge_coreclr|edge_nativeclr|memoryjs|robotjs|nut-js|nut-tree/i;

  // ---- small helpers ------------------------------------------------------

  function basenameAny(p) {
    const text = String(p);
    const slash = text.lastIndexOf("/");
    const backslash = text.lastIndexOf("\\");
    const idx = slash > backslash ? slash : backslash;
    return idx >= 0 ? text.substring(idx + 1) : text;
  }

  const normalizeSlashes = p => String(p || "").replace(/\\/g, "/");
  const moduleFromPath = lowerPath => {
    const m = MODULE_NAME_RE.exec(lowerPath);
    return m ? m[1] : "unbekannt";
  };
  const removeSecondaryMatches = matches => matches.filter(label => !SECONDARY[label]);

  function matchPatterns(content, patternList) {
    const hits = [];
    for (let i = 0; i < patternList.length; i += 1) {
      if (patternList[i][0].test(content)) hits.push(patternList[i][1]);
    }
    return hits;
  }

  // ---- state --------------------------------------------------------------

  let deadline = time() + TIME_BUDGET_SECONDS;
  let timedOut = false;
  const timedOutError = {};
  function isTimedOut() {
    return !!timedOut || !(time() < deadline) && (timedOut = true, true);
  }

  const installations = {};        // "discord/app-1.0.9000" -> true
  const findings = [];             // DISCORD JS BEFUNDE
  const scannedFiles = Object.create(null);
  const clientMods = [];           // ClientMods
  const checkedMods = Object.create(null);
  const asarOverrides = [];        // resources/app overrides
  const errors = [];               // DISCORD JS ERRORS

  // ---- one JS file --------------------------------------------------------

  function scanFile(filePath, context, variant, appVersion) {
    const lowerPath = normalizeSlashes(filePath).toLowerCase();
    if (scannedFiles[lowerPath]) return;
    scannedFiles[lowerPath] = true;

    let size = fileSize(filePath);
    if (typeof size === "string") size = Number(size);
    if (!size || size > MAX_FILE_SIZE) return;

    const useExtraPatterns = context === "extra_js" && size > EXTRA_JS_LARGE;
    let content = "";
    try {
      content = String(readFile(filePath, "utf-8") || "");
    } catch (err) {
      return;
    }

    // An untouched index file that is only the standard require() wrapper is fine.
    const compact = content.replace(/\r?\n/g, "");
    if (
      (context === "core_index" && CORE_ASAR_EXACT_RE.test(compact)) ||
      (context === "module_index" && ANY_ASAR_EXACT_RE.test(compact))
    ) return;

    const allMatches = matchPatterns(content, useExtraPatterns ? EXTRA_JS_PATTERNS : ALL_PATTERNS);
    const reportedMatches = context === "core_index" || context === "asar_override" ? allMatches : removeSecondaryMatches(allMatches);
    const hasHighSeverity = allMatches.some(label => HIGH_SEVERITY[label]);
    if (!hasHighSeverity) return;

    let modifiedAt = 0;
    try {
      modifiedAt = Number(lastWrite(filePath)) || 0;
    } catch (err) {}
    let hash = "";
    try {
      hash = sha1(filePath);
    } catch (err) {}

    let type = "MODIFIZIERT";
    if (context === "extra_js" || context === "asar_override") {
      type = "ZUSAETZLICHE_DATEI";
    } else if (context === "core_index") {
      type = CORE_ASAR_INLINE_RE.test(content) ? "INJIZIERT" : "ERSETZT";
    } else if (context === "module_index") {
      type = ANY_ASAR_EXACT_RE.test(compact) ? "INJIZIERT" : "ERSETZT";
    }

    const finding = {
      Path: filePath,
      Variante: variant,
      AppVersion: appVersion,
      Modul: moduleFromPath(lowerPath),
      Kontext: context,
      Typ: type,
      Bewertung: "HOCHVERDAECHTIG",
      Groesse: size,
      Zeilen: content.split(/\r?\n/).length,
      GeaendertAm: modifiedAt,
      SHA1: hash,
      Muster: reportedMatches,
      AlleMuster: allMatches
    };
    if (context === "core_index" || context === "module_index" || context === "asar_override") {
      finding.Vorschau = content.length > 3000
        ? content.slice(0, 1500) + "\n[...GEKUERZT...]\n" + content.slice(-800)
        : content;
    }
    findings.push(finding);
  }

  // ---- main scan ----------------------------------------------------------

  let users = [];
  try {
    users = subDirs("C:/Users") || [];
  } catch (err) {}
  for (let i = 0; i < users.length; i += 1) users[i] = basenameAny(users[i]);

  const discordChannels = ["Discord", "DiscordPTB", "DiscordCanary", "DiscordDevelopment"];

  for (let ui = 0; ui < users.length; ui += 1) {
    if (isTimedOut()) break;
    const userLocal = "C:/Users/" + users[ui] + "/AppData/Local";

    for (let ci = 0; ci < discordChannels.length; ci += 1) {
      if (isTimedOut()) break;
      const discordRoot = userLocal + "/" + discordChannels[ci];
      let appDirs = [];
      try {
        appDirs = subDirs(discordRoot) || [];
      } catch (err) {
        continue;
      }

      for (let ai = 0; ai < appDirs.length; ai += 1) {
        if (isTimedOut()) break;
        const appDirName = basenameAny(appDirs[ai]);
        if (appDirName.indexOf("app-") !== 0) continue;

        const variant = discordChannels[ci].toLowerCase();
        installations[variant + "/" + appDirName] = true;

        // modules/: index.js files (core / module) and extra .js files
        const modulesDir = discordRoot + "/" + appDirName + "/modules";
        try {
          walk(modulesDir, function (file) {
            if (isTimedOut()) throw timedOutError;
            const baseLower = base(file).toLowerCase();
            if (String(file).indexOf("node_modules") >= 0) return;
            if (baseLower === "index.js") {
              const isCore = String(file).toLowerCase().indexOf("discord_desktop_core") >= 0;
              scanFile(file, isCore ? "core_index" : "module_index", variant, appDirName);
            } else if (baseLower.length > 3 && baseLower.substring(baseLower.length - 3) === ".js") {
              scanFile(file, "extra_js", variant, appDirName);
            }
          });
        } catch (err) {
          if (err === timedOutError) break;
          errors.push("WALK " + variant + "/" + appDirName + ": " + String(err).slice(0, 200));
        }

        // resources/app: list files and scan .js overrides
        const resourcesApp = discordRoot + "/" + appDirName + "/resources/app";
        const appFiles = [];
        try {
          walk(resourcesApp, function (file) {
            if (isTimedOut()) throw timedOutError;
            const baseLower = base(file).toLowerCase();
            appFiles.push(normalizeSlashes(file));
            if (baseLower.length > 3 && baseLower.substring(baseLower.length - 3) === ".js") {
              scanFile(file, "asar_override", variant, appDirName);
            }
          });
        } catch (err) {
          if (err === timedOutError) break;
        }
        if (appFiles.length) {
          asarOverrides.push({
            Pfad: resourcesApp,
            Variante: variant,
            AppVersion: appDirName,
            Dateien: appFiles.length,
            Liste: appFiles.length > 30 ? appFiles.slice(0, 30) : appFiles
          });
        }
      }
    }

    // Client mods: BetterDiscord (Roaming) / Vencord (Roaming, Local, Downloads)
    if (!checkedMods.bd) {
      const betterDiscordPath = "C:/Users/" + users[ui] + "/AppData/Roaming/BetterDiscord";
      try {
        const dirs = subDirs(betterDiscordPath);
        if (dirs && dirs.length) {
          checkedMods.bd = true;
          clientMods.push({ Mod: "BetterDiscord", Path: betterDiscordPath });
        }
      } catch (err) {}
    }
    if (!checkedMods.vc) {
      const vencordPaths = [
        "C:/Users/" + users[ui] + "/AppData/Roaming/Vencord",
        "C:/Users/" + users[ui] + "/AppData/Local/Vencord",
        "C:/Users/" + users[ui] + "/Downloads/Vencord"
      ];
      for (let vi = 0; vi < vencordPaths.length; vi += 1) {
        try {
          const dirs = subDirs(vencordPaths[vi]);
          if (dirs && dirs.length) {
            checkedMods.vc = true;
            clientMods.push({ Mod: "Vencord", Path: vencordPaths[vi] });
            break;
          }
        } catch (err) {}
      }
    }
  }

  // Loaded cheat modules inside Discord processes
  const cheatModules = [];
  const discordProcesses = ["Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "DiscordDevelopment.exe"];
  for (let pi = 0; pi < discordProcesses.length; pi += 1) {
    if (isTimedOut()) break;
    let pids = [];
    try {
      pids = processIDs(discordProcesses[pi]) || [];
    } catch (err) {}
    for (let qi = 0; qi < pids.length; qi += 1) {
      try {
        const info = processInfo(pids[qi]);
        if (!info) continue;
        let modulesJson;
        try {
          modulesJson = JSON.stringify(info.modules);
        } catch (err) {
          continue;
        }
        if (!modulesJson || modulesJson === "null" || modulesJson === "[]") continue;
        if (PROCESS_MODULE_RE.test(modulesJson)) {
          const match = modulesJson.match(PROCESS_MODULE_RE);
          cheatModules[cheatModules.length] = {
            Prozess: discordProcesses[pi],
            Pid: pids[qi],
            Match: match ? match[0] : "?",
            Exe: info.exe || "",
            CommandLine: info.command_line || ""
          };
        }
      } catch (err) {}
    }
  }

  if (findings.length) {
    try {
      metadata("tag.discord_cheat_injection", "1");
    } catch (err) {}
  }
  if (cheatModules.length) {
    try {
      metadata("tag.discord_cheat_module", "1");
    } catch (err) {}
  }

  if (errors.length) log("DISCORD JS ERRORS", errors);
  log(DETECTION, {
    DiscordInstallationen: Object.keys(installations).length,
    Befunde: findings.length,
    AsarOverrides: asarOverrides.length,
    ClientMods: clientMods.length ? clientMods : "keine",
    CheatModule: cheatModules.length,
    TimedOut: timedOut
  });
  if (findings.length) log("DISCORD JS BEFUNDE", findings);
  if (asarOverrides.length) log("DISCORD ASAR OVERRIDES", asarOverrides);
  if (cheatModules.length) log("DISCORD CHEAT-MODULE GELADEN", cheatModules);
})();
