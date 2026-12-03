"""Guest-only instrumentation: real Qt mouse delivery, external actions captured."""

import json
import sys
from pathlib import Path

BUTTON_CASES = {
    "ping": [["run", "--ping-now"]],
    "refresh-happ": [["args", "--update-subs-force"], ["load"]],
    "refresh-incy": [["args", "--update-incy-subs-force"], ["load"]],
    "star": [["args", "--favourite", "WireGuard", "Button fixture"]],
    "row-import": [["import", "WireGuard"]],
    "header-import": [["import", "WireGuard"]],
    "setup": [["setup", "fixture-setup"]],
    "quick": [["quick", "Long favourite " * 20]],
    "tool-dns_leak_test": [["check", "dns"]],
    "tool-ip_info": [["check", "ip"]],
    "tool-speed_test": [["check", "speed"]],
    "tool-clear_caches": [["args", "--tool", "clear_caches"]],
    "tool-killswitch": [["args", "--tool", "killswitch"]],
    "tool-settings": [["args", "--tool", "settings"]],
}


def cases(surface: str, layout: str) -> list[str]:
    names = ["ping", "star", "quick"]
    if layout == "tree":
        names += ["refresh-happ", "refresh-incy", "setup"]
        if surface == "window":
            names += ["row-import"]
    else:
        names += ["header-import"]
    if surface == "panel":
        names += [name for name in BUTTON_CASES if name.startswith("tool-")]
    return names


def verify_clicks(path: Path) -> None:
    records = json.loads(path.read_text())
    expected = {
        (surface, layout, name, edge)
        for surface, layout in (
            ("panel", "tree"),
            ("window", "tree"),
            ("window", "tabs"),
            ("window", "sidebar"),
        )
        for name in cases(surface, layout)
        for edge in ("center", "right")
    }
    seen = set()
    for record in records:
        key = tuple(record.get(field) for field in ("surface", "layout", "name", "edge"))
        if key not in expected or key in seen:
            raise ValueError(f"unexpected/duplicate scrollbar button case: {key}")
        seen.add(key)
        if (
            record.get("scrollable") is not True
            or record.get("fits") is not True
            or record.get("commands") != BUTTON_CASES[key[2]]
        ):
            raise ValueError(f"scrollbar button did not receive its own click: {record}")
    if seen != expected:
        raise ValueError(f"missing scrollbar button click cases: {expected - seen}")


def instrument(plugin: Path) -> None:
    widget = plugin / "Widget.qml"
    source = widget.read_text()
    guards = {
        "runArgs(args)": '["args"].concat(args)',
        "run(flag)": '["run", flag]',
        "loadServers()": '["load"]',
        "runProviderSetup(command)": '["setup", command]',
        "startImport(prov)": '["import", prov.name]',
        "activateServerRow(row)": '["row", row.kind]',
        "quickConnect(chip)": '["quick", chip.name]',
        "openCheck(kind, standalone)": '["check", kind]',
    }
    for signature, value in guards.items():
        anchor = f"  function {signature} {{"
        assert source.count(anchor) == 1, signature
        source = source.replace(
            anchor,
            anchor
            + f"\n    if (auditIpc.auditButtons) {{ auditIpc.auditClicks.push({value}); return }}",
        )
    anchor = "    function auditSnapshot(): string {"
    assert source.count(anchor) == 1
    source = source.replace(
        anchor,
        """
    property bool auditButtons: false
    property var auditClicks: []
    function auditPrepareButtons(surface: string, layout: string): void {
      auditButtons = true
      root.checkOpen = false
      root.closeProfileBar()
      root.serverFilter = ""
      root.windowLayout = layout
      root.providerFilter = layout === "tree" ? "" : "WireGuard"
      if (surface === "panel") { appWindow.visible = false; root.open() }
      else root.openWindow()
      var servers = [{ name: "Button fixture", ping: "timeout", favourite: true, active: false }]
      for (var i = 0; i < 50; i++)
        servers.push({ name: "Filler " + i, ping: "~999 ms", active: false })
      root.quick = { favourites: [{ name: "Long favourite ".repeat(20),
        provider: "WireGuard", active: false }], recent: [] }
      root.serverProviders = [
        { name: "WireGuard", total: 51, importer: "file" },
        { name: "Happ", total: 51 }, { name: "INCY", total: 51 },
        { name: "Cloudflare WARP", total: 0 }
      ]
      root.expandedGroups = { "provider:WireGuard": true, "provider:Happ": true,
        "provider:INCY": true, "provider:Cloudflare WARP": true, wg: true, happ: true, incy: true }
      root.serverGroups = [
        { id: "wg", provider: "WireGuard", title: "WireGuard", servers: servers },
        { id: "happ", provider: "Happ", title: "Subscription",
          summary: "1/120 · ~999 ms", servers: servers },
        { id: "incy", provider: "INCY", title: "Subscription", servers: servers },
        { id: "setup", provider: "Cloudflare WARP", title: "Setup",
          setup: "fixture-setup", servers: [] }
      ]
    }
    function auditLocateButton(name: string): void {
      var list = root.activeList
      if (["star", "row-import", "refresh-happ", "refresh-incy", "setup"].indexOf(name) === -1) {
        list.positionViewAtBeginning()
        return
      }
      for (var i = 0; i < root.serverRows.length; i++) {
        var row = root.serverRows[i]
        if ((name === "star" && row.kind === "server" && row.group.provider === "WireGuard"
              && row.server.name === "Button fixture")
            || (name === "row-import" && row.kind === "provider"
              && row.provider.name === "WireGuard")
            || (name === "refresh-happ" && row.kind === "provider" && row.provider.name === "Happ")
            || (name === "refresh-incy" && row.kind === "provider" && row.provider.name === "INCY")
            || (name === "setup" && row.kind === "group" && row.group.setup)) {
          list.positionViewAtIndex(i, ListView.Center)
          return
        }
      }
      throw new Error("No fixture row for " + name)
    }
    function auditClickButton(name: string, edge: string): string {
      auditClicks = []
      var result = root.activeList.auditClickButton(name, edge)
      result.commands = auditClicks
      return JSON.stringify(result)
    }
"""
        + anchor,
    )
    widget.write_text(source)

    path = plugin / "ServerList.qml"
    source = path.read_text().replace(
        "import QtQuick\n", "import QtQuick\nimport QtTest as Test\n", 1
    )
    anchor = "ListView {\n  id: list"
    assert source.count(anchor) == 1
    source = source.replace(
        anchor,
        anchor
        + """
  Test.TestCase { id: clickProbe; when: false; optional: true }
  function auditFind(item, name) {
    if (item.objectName === name && item.visible && item.enabled) return item
    var children = item.children || []
    for (var i = 0; i < children.length; i++) {
      var found = auditFind(children[i], name)
      if (found) return found
    }
    return null
  }
  function auditClickButton(name, edge) {
    var target = name === "ping" ? pingMouse : name === "header-import" ? headerImportMouse
      : auditFind(list.contentItem, "audit-" + name)
    if (!target || !target.visible || !target.enabled)
      throw new Error("Missing visible button " + name)
    var pos = target.mapToItem(list, 0, 0)
    var barLeft = list.ScrollBar.vertical.mapToItem(list, 0, 0).x
    var x = edge === "right" ? pos.x + target.width - 1 : pos.x + target.width / 2
    var y = pos.y + target.height / 2
    var fits = pos.x >= 0 && pos.x + target.width < barLeft
      && y >= 0 && y < list.height
    clickProbe.mouseMove(list, Math.min(list.width - 1, x), y)
    clickProbe.wait(30)
    clickProbe.mouseClick(list, Math.min(list.width - 1, x), y)
    return { name: name, edge: edge, fits: fits, scrollable: list.contentHeight > list.height,
      left: pos.x, right: pos.x + target.width, scrollbarLeft: barLeft,
      top: pos.y, bottom: pos.y + target.height, viewHeight: list.height }
  }
""",
    )
    path.write_text(source)
    path = plugin / "ServerRow.qml"
    source = path.read_text()
    for name, selector in (
        ("starMouse", "star"),
        ("importMouse", "row-import"),
        ("setupMouse", "setup"),
    ):
        source = source.replace(
            f"id: {name}\n", f'id: {name}\n        objectName: "audit-{selector}"\n'
        )
    source = source.replace(
        "id: subRefresh\n",
        'id: subRefresh\n      objectName: "refresh-"\n'
        '        + (serverRow.isHappProvider ? "happ" : "incy")\n',
    )
    path.write_text(source)
    # Name the actual inner MouseArea, not the decorative refresh Item.
    path = plugin / "HappSubRefresh.qml"
    path.write_text(
        path.read_text().replace(
            "id: refreshMouse\n", 'id: refreshMouse\n    objectName: "audit-" + root.objectName\n'
        )
    )
    for filename, name in (
        ("QuickConnect.qml", '"audit-quick"'),
        ("ToolButtons.qml", '"audit-tool-" + modelData.key'),
    ):
        path = plugin / filename
        source = path.read_text()
        anchor = (
            "      required property var modelData"
            if filename == "ToolButtons.qml"
            else "        required property var modelData"
        )
        assert source.count(anchor) == 1
        # Button and its MouseArea share geometry; QtTest dispatches through the window hit-test.
        path.write_text(source.replace(anchor, anchor + f"\n        objectName: {name}"))


if __name__ == "__main__":
    if sys.argv[1] == "instrument":
        instrument(Path(sys.argv[2]))
    elif sys.argv[1] == "cases":
        print("\n".join(cases(sys.argv[2], sys.argv[3])))
    elif sys.argv[1] == "verify":
        verify_clicks(Path(sys.argv[2]))
