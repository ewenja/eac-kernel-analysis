/*
 * Echo custom detection: g_M | Prefetch  ("PrefetchLoader" rules A / B / C + integrity checks)
 * Parses prefetch entries + PE headers and flags tainted DirectX / runtime module loads,
 * static-import evasion, and d3dcompiler 43/47 loads.
 * Host API globals: walk, prefetch, pe, fileSize, lastWrite, sha1, yara, metadata, log, currentUserFolder.
 */
(function () {
  const metadataTags = Object.create(null); // tags already written via metadata()

  function listToSet(names, out = {}) {
    for (let i = 0; i < (names || []).length; i++) out[names[i].toLowerCase()] = true;
    return out;
  }

  const basenameLower = p => String(p).split(/[\\/]/).pop().toLowerCase();
  const stripVolumeGuid = p => String(p).replace(/^\\VOLUME\{[^}]+\}/i, "");

  function formatDate(ts) {
    if (ts && !(ts <= 0)) {
      return new Date(1e3 * ts).toLocaleString("de-DE", {
        day: "2-digit", month: "2-digit", year: "numeric",
        hour: "2-digit", minute: "2-digit", second: "2-digit"
      });
    }
    return null;
  }

  const LEGACY_DX = listToSet(["d3dx9_43.dll", "d3dx10_43.dll", "d3dx11_43.dll"]);
  const RUNTIME_DLLS = listToSet(["ws2_32.dll", "vcruntime140.dll", "msvcp140.dll"]);
  const LEGACY_DX_WITH_COMPILER = listToSet(["d3dx9_43.dll", "d3dx10_43.dll", "d3dx11_43.dll", "d3dcompiler_43.dll"]);
  const WHITELIST_MODULES = listToSet([
    "cfx_curl_x86_64.dll", "steamclient.dll", "steam_api.dll", "steam_api64.dll", "steamclient64.dll",
    "bink2w64.dll", "gfsdk_shadowlib.dll", "gfsdk_txaa_alpharesolve.win64.dll"
  ]);
  const SKIP_EXE = listToSet(["gta5.exe", "werfault.exe"]);

  const DIRECTX_STATIC_IMPORT_RULE =
    'rule directx_static_import {\n  strings:\n    $a = "d3d9.dll" ascii nocase wide\n    $b = "d3d10.dll" ascii nocase wide\n' +
    '    $c = "d3d11.dll" ascii nocase wide\n    $d = "d3dx9_43.dll" ascii nocase wide\n    $e = "d3dx10_43.dll" ascii nocase wide\n' +
    '    $f = "d3dx11_43.dll" ascii nocase wide\n    $g = "d3dcompiler_43.dll" ascii nocase wide\n  condition:\n    any of them\n}\n';

  const systemDrivePrefix = currentUserFolder.replace(/\//g, "\\").split("\\")[0] + "\\";
  const systemDriveNoSlash = systemDrivePrefix.slice(0, -1);
  const VOLUME_GUID_RE = /^\\VOLUME\{[0-9a-fA-F-]+\}\\/i;
  const SYS32_RE = /\\windows\\(system32|syswow64)\\/i;
  const XINPUT_RE = /^xinput1_\d+\.dll$/;

  const integrityFindings = [];
  const ruleAHits = [];
  const ruleBHits = [];
  const ruleCHits = [];

  // ---- analysis helpers ----

  function fullSystemPath(strippedPath) {
    return systemDriveNoSlash + strippedPath;
  }

  function parsePeInfo(filePath) {
    if (!filePath) return null;
    try {
      const info = pe(filePath);
      if (!info) return null;
      const out = {};
      if (info.machine) out.machine = info.machine;
      if (info.timestamp) { out.peTimestamp = info.timestamp; out.peDate = formatDate(info.timestamp); }
      if (info.subsystem) out.subsystem = info.subsystem;
      if (info.image_size) out.imageSize = info.image_size;
      if (info.checksum) out.checksum = info.checksum;
      if (info.linker_version) out.linkerVersion = info.linker_version;
      if (info.os_version) out.osVersion = info.os_version;
      if (info.original_filename) out.originalFilename = info.original_filename;
      if (info.product_name) out.productName = info.product_name;
      if (info.company_name) out.companyName = info.company_name;
      if (info.file_version) out.fileVersion = info.file_version;
      if (info.file_description) out.fileDescription = info.file_description;
      return out;
    } catch (err) {
      return null;
    }
  }

  function analyzePrefetchEntry(pf, pfPath) {
    const filesAccessed = pf.files_accessed;
    const exe = basenameLower((pf.path || pfPath).replace(/-[0-9a-f]{8}\.pf$/i, ""));
    const exeLong = exe.length >= 29; // prefetch exe name truncated at 29 chars
    const runTimes = (pf.last_run_times || []).filter(t => t > 0);
    const allRunTimes = [];
    for (let i = 0; i < runTimes.length; i++) allRunTimes.push(formatDate(runTimes[i]));

    const parsed = {
      exe: exe,
      exePath: null,
      pfPath: pfPath,
      dxA: null,
      runtime: null,
      dxB: null,
      dc47: false,
      dc47Sys: false,
      dc43: false,
      dc43Sys: false,
      whitelisted: null,
      hasXinput: false,
      doubles: 0,
      whitespace: 0,
      noGuid: 0,
      sys32Modules: [],
      legacyDxModules: [],
      allModuleCount: filesAccessed.length,
      runCount: pf.run_count || runTimes.length,
      lastRun: runTimes.length ? formatDate(Math.max.apply(null, runTimes)) : null,
      lastRunRaw: runTimes.length ? Math.max.apply(null, runTimes) : 0,
      allRunTimes: allRunTimes,
      volumes: pf.volumes || null,
      dirCount: pf.directories ? pf.directories.length : null
    };

    const seenDuplicate = {};
    const seenSys32 = {};
    const seenLegacy = {};
    for (let i = 0; i < filesAccessed.length; i++) {
      const raw = filesAccessed[i];
      if (typeof raw !== "string" || !raw) continue;
      if (seenDuplicate[raw]) parsed.doubles++; else seenDuplicate[raw] = true;
      if (/\s{2,}$/.test(raw)) parsed.whitespace++;
      if (!VOLUME_GUID_RE.test(raw)) parsed.noGuid++;

      const base = basenameLower(raw);
      const stripped = stripVolumeGuid(raw);

      if (!parsed.exePath && (base === exe || (exeLong && base.indexOf(exe) === 0))) {
        parsed.exePath = fullSystemPath(stripped);
      }
      if (WHITELIST_MODULES[base] && !parsed.whitelisted) parsed.whitelisted = base;
      if (XINPUT_RE.test(base)) parsed.hasXinput = true;
      if (base === "d3dcompiler_47.dll") {
        parsed.dc47 = true;
        if (SYS32_RE.test(raw)) parsed.dc47Sys = true;
      }
      if (base === "d3dcompiler_43.dll") {
        parsed.dc43 = true;
        if (SYS32_RE.test(raw)) parsed.dc43Sys = true;
      }
      if (SYS32_RE.test(raw)) {
        if (!parsed.dxA && LEGACY_DX[base]) parsed.dxA = base;
        if (!parsed.runtime && RUNTIME_DLLS[base]) parsed.runtime = base;
        if (!parsed.dxB && LEGACY_DX_WITH_COMPILER[base]) parsed.dxB = base;
        if (!seenSys32[base]) {
          seenSys32[base] = true;
          parsed.sys32Modules.push({ dll: base, path: raw });
        }
      }
      if ((LEGACY_DX[base] || LEGACY_DX_WITH_COMPILER[base]) && !seenLegacy[base]) {
        seenLegacy[base] = true;
        parsed.legacyDxModules.push({ dll: base, sys32: SYS32_RE.test(raw), rawPath: stripVolumeGuid(raw) });
      }
    }
    return parsed;
  }

  function inspectExecutable(state) {
    const fileInfo = fileInfoOf(state.exePath);
    const peInfo = fileInfo.exists ? parsePeInfo(state.exePath) : null;
    return {
      exe: state.exe,
      path: state.exePath,
      exists: fileInfo.exists,
      size: fileInfo.size,
      modified: fileInfo.modified,
      sha1: fileInfo.sha1,
      pe: peInfo
    };
  }

  function hasStaticDirectXImport(filePath) {
    let size = null;
    try {
      size = fileSize(filePath);
    } catch (err) {
      return null;
    }
    if (size) {
      try {
        const matches = yara(filePath, DIRECTX_STATIC_IMPORT_RULE);
        return !(!matches || !matches.length);
      } catch (err) {
        return null;
      }
    }
  }

  function fileInfoOf(filePath) {
    const info = { path: filePath, exists: false, size: null, modified: null, modifiedRaw: 0, sha1: null };
    if (!filePath) return info;
    let size;
    try {
      size = fileSize(filePath);
    } catch (err) {
      return info;
    }
    if (typeof size === "string") size = Number(size);
    if (!size) return info;
    info.exists = true;
    info.size = size;
    try {
      const modifiedRaw = Number(lastWrite(filePath)) || 0;
      info.modifiedRaw = modifiedRaw;
      info.modified = formatDate(modifiedRaw);
    } catch (err) {}
    try {
      info.sha1 = sha1(filePath);
    } catch (err) {}
    return info;
  }

  function prefetchSummary(state) {
    const pfInfo = fileInfoOf(state.pfPath);
    return {
      pfFile: state.pfPath,
      pfSize: pfInfo.size,
      pfModified: pfInfo.modified,
      pfSha1: pfInfo.sha1,
      runCount: state.runCount,
      lastRun: state.lastRun,
      allRunTimes: state.allRunTimes,
      modulesLoaded: state.allModuleCount,
      directoriesAccessed: state.dirCount,
      volumes: state.volumes
    };
  }

  function moduleLists(state) {
    return { sys32: state.sys32Modules, legacyDx: state.legacyDxModules };
  }

  // ---- tags / findings ---------------------------------------------------

  function addMetadataTag(tag) {
    if (!metadataTags[tag]) {
      metadataTags[tag] = true;
      metadata(tag, "1");
    }
  }

  function reportIntegrity(state) {
    if (state.doubles) {
      addMetadataTag("tag.prefetch_double");
      integrityFindings.push({ exe: state.exe, finding: "double", count: state.doubles });
    }
    if (state.whitespace) {
      addMetadataTag("tag.prefetch_white");
      integrityFindings.push({ exe: state.exe, finding: "whitespace", count: state.whitespace });
    }
    if (state.noGuid) {
      addMetadataTag("tag.prefetch_module_tamper");
      integrityFindings.push({ exe: state.exe, finding: "noVolumeGuid", count: state.noGuid });
    }
  }

  // ---- rules -------------------------------------------------------------

  function evaluateRuleA(state) {
    if (!(state.hasXinput && state.dxA && state.runtime)) return;
    if (state.whitelisted) return;
    addMetadataTag("tag.prefetch_hit_a");
    ruleAHits.push({
      rule: "A",
      trigger: { legacyDx: state.dxA, runtime: state.runtime },
      prefetch: prefetchSummary(state),
      executable: inspectExecutable(state),
      modules: moduleLists(state)
    });
  }

  function evaluateRuleB(state) {
    if (!(state.hasXinput && state.dxB && state.exePath)) return;
    if (hasStaticDirectXImport(state.exePath) !== false) return;
    addMetadataTag("tag.prefetch_hit_b");
    ruleBHits.push({
      rule: "B",
      trigger: { legacyDx: state.dxB, staticImport: false },
      prefetch: prefetchSummary(state),
      executable: inspectExecutable(state),
      modules: moduleLists(state)
    });
  }

  function evaluateRuleC(state) {
    if (!(state.hasXinput && state.dc47 && state.dc43 && (state.dc47Sys || state.dc43Sys))) return;
    addMetadataTag("tag.prefetch_hit_c");
    ruleCHits.push({
      rule: "C",
      trigger: {
        d3dcompiler47: { loaded: state.dc47, fromSystem32: state.dc47Sys },
        d3dcompiler43: { loaded: state.dc43, fromSystem32: state.dc43Sys }
      },
      prefetch: prefetchSummary(state),
      executable: inspectExecutable(state),
      modules: moduleLists(state)
    });
  }

  walk(systemDrivePrefix + "Windows\\Prefetch", function (filePath) {
    if (!/\.pf$/i.test(filePath)) return;
    let pf;
    try {
      pf = prefetch(filePath);
    } catch (err) {
      return;
    }
    if (!(pf && Array.isArray(pf.files_accessed))) return;

    const state = analyzePrefetchEntry(pf, filePath);
    reportIntegrity(state);
    if (!SKIP_EXE[state.exe]) {
      evaluateRuleA(state);
      evaluateRuleB(state);
      evaluateRuleC(state);
    }
  });

  if (integrityFindings.length) log("PrefetchLoader Integrity", integrityFindings);
  if (ruleAHits.length) log("PrefetchLoader Rule A", ruleAHits);
  if (ruleBHits.length) log("PrefetchLoader Rule B", ruleBHits);
  if (ruleCHits.length) log("PrefetchLoader Rule C", ruleCHits);
})();
