/*
 * Echo custom detection: XSEC | Logitech Script Check [FREE]
 * Reports Logitech G HUB Lua scripts (script.lua) with created/edited ages, runs the YARA rule
 * WeaponConfigStrings against them and reports deleted scripts from the journal.
 * Host API globals: log, result, severe, currentUserFolder, walk, journal, createdAt, lastWrite, yara.
 */
(function () {
  log("------ Made by XSEC | discord.gg/xsec ------");
  log("");

  var now = Date.now();
  var scriptsDir = currentUserFolder + "\\AppData\\Local\\LGHUB\\scripts";
  var journalEntries = journal();

  function formatAge(ms) {
    var seconds = Math.floor(ms / 1e3);
    var minutes = Math.floor(seconds / 60);
    var hours = Math.floor(minutes / 60);
    var days = Math.floor(hours / 24);
    return days > 0 ? days + "d ago" : hours > 0 ? hours + "h ago" : minutes > 0 ? minutes + "m ago" : seconds + "s ago";
  }

  walk(scriptsDir, function (file) {
    if (file.endsWith("script.lua")) {
      var createdAge = formatAge(now - 1e3 * createdAt(file));
      var editedAge = formatAge(now - 1e3 * lastWrite(file));
      log("[Logitech Script Check] Script found @ " + editedAge);
      result("[Logitech Script found @ Created: " + createdAge + " Edited: " + editedAge, severe);
      yara(file, 'rule WeaponConfigStrings{\r\n    strings:\r\n        $ak47_handmade_sight = "AK47_2_HANDMADESIGHT"\r\n        $ak47_holo_sight = "AK47_2_HOLOSIGHT"\r\n        $ak47_muzzle_boost = "AK47_2_MUZZLEBOOST"\r\n        $ak47_rpm = "AK47_RPM"\r\n        $ak47_bullets = "AK47_BULLETS"\r\n        $mp5a4_rpm = "MP5A4_RPM"\r\n        $mp5a4_x8_scope = "MP5A4_2_X8_SCOPE"\r\n        $mp5a4_x16_scope = "MP5A4_2_X16_SCOPE"\r\n        $mp5a4_muzzle_boost = "MP5A4_1_MUZZLEBOOST"\r\n        $mp5a4_handmade_sight = "MP5A4_1_HANDMADESIGHT"\r\n        $mp5a4_holo_sight = "MP5A4_1_HOLOSIGHT"\r\n        $mp5a4_silencer = "MP5A4_1_SILENCER"\r\n        $thompson_1 = "THOMPSON_1"\r\n        $thompson_2 = "THOMPSON_2"\r\n        $thompson_rpm = "THOMPSON_RPM"\r\n    condition:\r\n        any of ($ak47_*, $mp5a4_*, $thompson_*)\r\n}\r\n');
    }
  });

  journalEntries.forEach(function (entry) {
    if (entry.path.endsWith("deleted" == entry.reason)) {
      var deletedAge = formatAge(now - 1e3 * entry.timestamp);
      log("[Logitech Script Check] Script deleted @ " + deletedAge + " " + Date(now));
      result("[Logitech Script deleted @ " + deletedAge, severe);
    }
  });
})();
