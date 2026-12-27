// Runs inside KDE's window manager (loaded by src/linux_tray.rs): on Wayland no window may choose its own place, so KWin
// would open the tray panel in the middle of the screen. This puts it beside the pointer, which has just clicked the
// icon. PID and TITLE are filled in; every other window is left alone.
(function () {
  function beside(at, area, size) {
    var clamp = function (v, lo, hi) { return Math.max(lo, Math.min(v, Math.max(lo, hi))); };
    var x = at.x - size.width / 2, y = area.y + area.height - size.height - 12;
    if (at.y < area.y) y = area.y + 12;
    else if (at.y < area.y + area.height && at.x < area.x) { x = area.x + 12; y = at.y - size.height; }
    else if (at.y < area.y + area.height && at.x >= area.x + area.width) { x = area.x + area.width - size.width - 12; y = at.y - size.height; }
    return {
      x: Math.round(clamp(x, area.x + 8, area.x + area.width - size.width - 8)),
      y: Math.round(clamp(y, area.y + 8, area.y + area.height - size.height - 8)),
      width: size.width,
      height: size.height,
    };
  }
  function added(w) {
    if (!w || w.pid !== PID || w.caption !== TITLE) return;
    w.skipTaskbar = w.skipPager = w.skipSwitcher = true;
    w.keepAbove = true;
    var at = { x: workspace.cursorPos.x, y: workspace.cursorPos.y };
    var place = function () {
      var g = w.frameGeometry;
      var to = beside(at, workspace.clientArea(KWin.MaximizeArea, w), g);
      if (to.x !== g.x || to.y !== g.y) w.frameGeometry = to;
    };
    place();
    // It gets lower when the vault locks.
    w.frameGeometryChanged.connect(place);
  }
  workspace.windowAdded.connect(added);
})();
