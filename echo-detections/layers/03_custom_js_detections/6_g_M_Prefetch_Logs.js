/*
 * Echo custom detection: g_M | Prefetch Logs  ("PrefetchDxCollector")
 * Walks Windows\Prefetch\*.pf and keeps every entry whose loaded-file list contains one of the
 * legacy DirectX compiler / D3DX DLLs. Host API globals: currentUserFolder, walk, prefetch, log.
 */
(function () {
  var DX_DLLS = {
    "d3dcompiler_43.dll": true,
    "d3dcompiler_47.dll": true,
    "d3dx9_43.dll": true,
    "d3dx10_43.dll": true,
    "d3dx11_43.dll": true
  };

  var systemDrive = currentUserFolder.replace(/\//g, "\\").split("\\")[0] + "\\";
  var entries = [];

  walk(systemDrive + "Windows\\Prefetch", function (filePath) {
    if (!/\.pf$/i.test(filePath)) return;
    var pf;
    try {
      pf = prefetch(filePath);
    } catch (err) {
      return;
    }
    if (!pf || !Array.isArray(pf.files_accessed)) return;

    var files = pf.files_accessed;
    for (var i = 0; i < files.length; i += 1) {
      var baseName = String(files[i] || "").split(/[\\/]/).pop().toLowerCase();
      if (DX_DLLS[baseName]) {
        entries.push(pf);
        break;
      }
    }
  });

  log("PrefetchDxCollector", { total: entries.length, entries: entries });
})();
