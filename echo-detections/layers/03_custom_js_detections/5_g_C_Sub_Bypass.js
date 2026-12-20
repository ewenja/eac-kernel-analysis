/*
 * Echo custom detection: g_C | Sub Bypass
 * Looks up subscription-bypass loader families (Dream / Squid / WYX / MixCode) in the
 * Amcache entries (file name, original file name, product name and directory clusters).
 * Host API globals: game, isGTAV, amcache, log.
 */
(function () {
  const DETECTION = "C | Sub Bypass";
  const gameName = typeof game === "undefined" ? "" : String(game || "");
  const isGta = typeof isGTAV === "function" ? isGTAV() : /gta/i.test(gameName);

  const FAMILIES = [
    { name: "Dream", tag: "DR", text: "Dream Client", active: /minecraft/i.test(gameName) },
    { name: "Squid", tag: "SQ", text: "Squid Bypass", active: isGta },
    { name: "WYX", tag: "WY", text: "WYX", active: isGta },
    { name: "MixCode", tag: "MX", text: "MixCode Bypass", active: isGta }
  ];

  const DREAM_NAMES = new Set(["dreamy220826exe", "dreamystage1unpackedexe"]);
  const SQUID_NAMES = new Set(["gayyyyydll"]);
  const WYX_NAMES = new Set(["wyxbin", "cheatwyxbin", "22hprodc", "arialiblackttf", "arialiredttf", "arialiwhitettf", "gayttf"]);
  const WYX_MARKER_NAMES = new Set(["wyxbin", "cheatwyxbin", "22hprodc"]);
  const MIXCODE_NAMES = new Set(["cheatbin", "intelbyowdbin", "replacedllobsbin", "usndisablerbin", "drivercleanercsrssbin", "driversys", "driver2sys", "payload1bin", "realtekhdaudiouniversaiserviceexe", "cleanerbat", "satzxmenuexe"]);
  const MIXCODE_MARKER_NAMES = new Set(["intelbyowdbin", "replacedllobsbin", "usndisablerbin", "drivercleanercsrssbin"]);
  const WYX_NAME_PATTERN = /(^|[^a-z0-9])wyx([^a-z0-9]|$)/;

  const asString = value => (value == null ? "" : String(value));
  const normalizeName = value => asString(value).toLowerCase().replace(/[^a-z0-9]/g, "");
  const normalizePath = value => asString(value).replaceAll("/", "\\").replace(/^\\(\?\?|\\\?)\\/, "");
  const basename = value => value.slice(value.lastIndexOf("\\") + 1);
  const dirnameLower = value => (value.lastIndexOf("\\") > 0 ? value.slice(0, value.lastIndexOf("\\")).toLowerCase() : "");

  const activeFamilies = new Set(FAMILIES.filter(family => family.active).map(family => family.name));
  if (activeFamilies.size === 0) return;

  const findingsByFamily = new Map(FAMILIES.map(family => [family.name, []]));
  const seenFindingKeys = new Set();
  const wyxDirectories = new Set();
  const wyxSameDirCandidates = [];
  const mixCodeDirClusters = new Map();

  // Dispatcher "uMhnNs": record a finding {family, entry, reason}, de-duplicated per family|path.
  function recordFinding(family, entry, reason) {
    if (!activeFamilies.has(family)) return;
    const key = family + "|" + entry.path.toLowerCase();
    if (!seenFindingKeys.has(key)) {
      seenFindingKeys.add(key);
      findingsByFamily.get(family).push({ ...entry, reason: reason });
    }
  }

  let amcacheEntries = [];
  try {
    const result = amcache();
    if (result && typeof result.length === "number") amcacheEntries = result;
  } catch (err) {
    log(JSON.stringify({ detection: DETECTION, source: "amcache", unavailable: asString(err) }));
  }

  for (const cacheEntry of amcacheEntries) {
    if (!cacheEntry) continue;
    const entryPath = normalizePath(cacheEntry.path || cacheEntry.file_name);
    if (!entryPath) continue;

    const fileName = asString(cacheEntry.file_name) || basename(entryPath);
    const originalFileName = asString(cacheEntry.original_file_name);
    const productName = asString(cacheEntry.product_name);
    const normalizedNames = [normalizeName(fileName), normalizeName(originalFileName)].filter(name => name);
    const searchText = (fileName + " " + originalFileName + " " + productName).toLowerCase();
    const dirLower = dirnameLower(entryPath);
    const matchEntry = {
      path: entryPath,
      file: fileName,
      original_file_name: originalFileName || undefined,
      product_name: productName || undefined
    };
    const wyxNameMatch = WYX_NAME_PATTERN.test(searchText);

    if (normalizedNames.some(name => DREAM_NAMES.has(name))) recordFinding("Dream", matchEntry, "supplied_name");
    if (normalizedNames.some(name => SQUID_NAMES.has(name))) recordFinding("Squid", matchEntry, "supplied_name");
    if (normalizedNames.some(name => WYX_NAMES.has(name))) {
      recordFinding("WYX", matchEntry, "supplied_name");
    } else if (wyxNameMatch) {
      recordFinding("WYX", matchEntry, "wyx_in_name_or_product");
    }
    if (dirLower && (wyxNameMatch || normalizedNames.some(name => WYX_MARKER_NAMES.has(name)))) wyxDirectories.add(dirLower);
    if (normalizedNames.includes("11exe")) wyxSameDirCandidates.push({ dir: dirLower, entry: matchEntry });
    if (searchText.includes("mixcode")) recordFinding("MixCode", matchEntry, "mixcodes_in_name_or_product");

    for (const normName of normalizedNames) {
      if (!dirLower || !MIXCODE_NAMES.has(normName)) continue;
      if (!mixCodeDirClusters.has(dirLower)) {
        if (mixCodeDirClusters.size >= 256) continue;
        mixCodeDirClusters.set(dirLower, { names: new Set(), marker: false, first: matchEntry });
      }
      const cluster = mixCodeDirClusters.get(dirLower);
      cluster.names.add(normName);
      cluster.marker = cluster.marker || MIXCODE_MARKER_NAMES.has(normName);
    }
  }

  for (const { dir, entry } of wyxSameDirCandidates) {
    if (wyxDirectories.has(dir)) recordFinding("WYX", entry, "same_directory_as_wyx_file");
  }
  for (const cluster of mixCodeDirClusters.values()) {
    if (cluster.names.size >= 2 && cluster.marker) {
      recordFinding("MixCode", cluster.first, "same_directory_companion_cluster:" + cluster.names.size);
    }
  }

  for (const family of FAMILIES) {
    const findings = findingsByFamily.get(family.name);
    if (family.active && findings.length !== 0) {
      log(JSON.stringify({
        detection: DETECTION,
        family: family.name,
        tag: family.tag,
        source: "amcache",
        match_count: findings.length,
        matches: findings.slice(0, 12),
        limits: "File-name match in Amcache only. A name can be reused or renamed, and the entry does not show what the file did."
      }));
      log(DETECTION + " result paused | tag=" + family.tag + " file=" + findings[0].file);
    }
  }
})();
