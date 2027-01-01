"""Replay the host's synthetic switch lab through the CLI and read-only MCP.

Requires a matching net-mcp source tree and binaries linked with this swtele.
The fixture's own seed, stdio and loopback server helpers stay in the host.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def compact(binary, env, session_type):
    queries = {
        "swtele.situation": ["交换网络值班全网态势", "哪些站点在恶化"],
        "swtele.telemetry.catalog": ["发现可查询的遥测维度"],
        "swtele.telemetry.coverage": ["遥测覆盖盲区"],
        "swtele.telemetry.summary": ["全网遥测指标分布和排名"],
        "swtele.intent": ["端口配置意图", "两批端口配置变更了什么"],
        "swtele.drift": ["检查端口配置漂移", "端口配置与运行态是否一致"],
        "swtele.measurement": ["这个端口的 CRC 比上次多了多少", "入口流量是多少", "单项实测值"],
        "swtele.dependencies": ["查看这台交换机的上游", "这台交换机连到哪台核心", "双向确认的直连链路"],
        "swtele.redundancy": ["聚合口还剩几条链路", "还有多少冗余带宽", "堆叠冗余"],
        "swtele.impact": ["这条上联断了会影响哪些设备", "下游会影响多少终端"],
        "swtele.errors": ["交换机错包排行"],
        "swtele.triage": ["交换机值班交接", "今天先处理什么", "核心交换机告警优先级"],
        "swtele.diagnose": ["用户反馈网络很卡", "交换机终端丢包", "间歇掉线"],
        "swtele.locate": ["交换台账 192.0.2.1 接在哪"],
        "swtele.review": ["交换机故障复核，业务恢复了吗"],
        "netops.review": ["昨天的问题恢复了吗"],
    }
    with subprocess.Popen([binary, "--catalog", "compact", "--allow", ""],
                          env=env, cwd=env["HOME"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            session = session_type(proc)

            def call(name, arguments):
                return session.rpc("tools/call", {"name": name, "arguments": arguments})["structuredContent"]

            for operation, phrases in queries.items():
                for phrase in phrases:
                    found = call("netops_operation_search", {"query": phrase})["matches"]
                    require(found and found[0]["operation"] == operation, f"Unexpected first hit for {phrase}")
            page = call("netops_operation_read", {"operation": "swtele.triage", "arguments": {}})
            follow = page["next_actions"][0]
            require(follow["operation"] == "swtele.diagnose", "Expected a scoped diagnostic follow-up")
            check = call("netops_operation_read", follow)
            require(check["result"]["batch"] == page["result"]["batch"], "Compact follow-up switched batch")
            verify = next(a for a in check["next_actions"] if a["operation"] == "swtele.measurement")
            proof = call("netops_operation_read", verify)
            require(proof["result"] == page["result"]["items"][0]["measurements"][0], "Compact evidence drift")
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
    print("Compact search and read dispatch passed")


def compare(host, client, cli, env, records):
    earlier, latest = [r["batch"] for r in records]
    tools = client.tools()
    expected_tools = {"situation", "telemetry_catalog", "telemetry_summary", "telemetry_coverage", "patrol", "intent", "drift", "triage", "diagnose", "measurement", "dependencies", "redundancy", "impact"}
    require({"swtele_" + name for name in expected_tools} <= tools, "Missing read bindings")
    require(not {"swtele_device_detail", "swtele_refresh", "swtele_silence_add", "swtele_doctor"} & tools, "Read-only scope widened")

    def call(name, arguments):
        wire = client.send("tools/call", {"name": name, "arguments": arguments})
        doc = wire["structuredContent"]
        require(doc["operation"] == name.replace("_", "."), f"Wrong envelope for {name}")
        return doc

    for name, arguments in [
        ("telemetry_catalog", {}),
        ("telemetry_coverage", {"batch": latest, "dimension": "counters"}),
        ("telemetry_summary", {"batch": latest, "compare": earlier, "metric": "crc"}),
        ("situation", {}),
        ("situation", {"batch": latest, "compare": earlier}),
    ]:
        doc = call("swtele_" + name, arguments)
        flags = [piece for key, value in arguments.items() for piece in ("--" + key, value)]
        native = host["native"](cli, env, *name.split("_"), *flags)
        # Standalone/stdio actions must carry the selected lab. Managed HTTP
        # binds the environment server-side and rejects client overrides.
        for row in [native, *native.get("items", [])]:
            for action in row.get("next_actions", []):
                args = action["arguments"]
                require(args.get("environment") == env["GATEWORK_ENVIRONMENT"], "Lost environment pin")
                if os.environ["GATEWORK_VERIFY_TRANSPORT"] == "http":
                    del args["environment"]
        require(native == doc["result"], f"{name} CLI and MCP differ")
        safe = json.dumps(doc)
        require(all(k not in safe for k in ('"mgmt"', '"target"', '"description"', '"raw"')),
                f"Private data in {name}")
        if name == "situation" and not arguments:
            require(not native["comparable"] and native["gaps"], "Unscheduled batches became a baseline")
        if name == "telemetry_summary":
            action = doc["next_actions"][0]
            require(action["operation"] == "swtele.measurement" and "target" not in action["arguments"],
                    "Expected a device-key follow-up")
            measured = call("swtele_measurement", action["arguments"])
            require(measured["result"]["delta"] == native["items"][0]["delta"] == 10, "Summary delta drift")
            require('"mgmt"' not in json.dumps(measured), "Address in key-only evidence")

    patrol = call("swtele_patrol", {"before": earlier, "after": latest})
    previous = host["native"](cli, env, "patrol", "--before", earlier, "--after", latest)
    require(patrol["result"]["reports"] == previous["reports"], "Patrol reports differ between entry points")
    expected = host["native"](cli, env, "duty", "--changes", "--detail", "--limit", "0")
    options = {"changes": True, "detail": True, "limit": 1}
    keys = []
    while True:
        doc = call("swtele_triage", options)
        page = doc["result"]
        require(page["batch"] == latest and page["summary"] == expected["summary"], "Summary drift")
        require(len(page["items"]) == 1, "Expected exactly one item per page")
        item = page["items"][0]
        keys.append(item["key"])
        if len(keys) == 1:
            require(item["role"] == "core" and item["priority"] == "P1", "Core fault buried")
            require("CRC +10" in item.get("evidence", ""), "Counter increment hidden")
            action = doc["next_actions"][0]
            require(action == item["action"], "Inconsistent next action")
            diagnosis = call("swtele_diagnose", action["arguments"])
            result = diagnosis["result"]
            verify_finding(host, cli, env, call, doc, diagnosis, earlier, latest)
            require(result["batch"] == latest and result["target"] == item["mgmt"], "Target drift")
            require(result["request"]["port"] == item["port"], "Port drift")
            require("commands" not in result and "proof" not in item, "Private data in task output")
        offset = doc["evidence"]["page"].get("next_offset")
        if offset is None:
            break
        require(offset == len(keys) < len(expected["items"]), "Invalid continuation")
        options.update(offset=offset, batch=latest, cursor=page["cursor"])
    require(keys == [r["key"] for r in expected["items"]], "Lost, repeated or reordered issue")

    edge, core = host["HOSTS"]
    deps = call("swtele_dependencies", {"batch": latest, "target": edge, "port": "Ethernet1/48",
                                        "direction": "upstream", "limit": 1})
    link, = deps["result"]["items"]
    require(deps["status"] == "ok" and link["state"] == "confirmed" and link["direction"] == "upstream"
            and link["to"]["mgmt"] == core and link["from"]["mgmt"] == edge, "Incorrect dependency")
    impact = call("swtele_impact", {"batch": latest, "target": core, "port": link["to"]["port"],
                                    "device-key": link["to"]["device_key"]})["result"]
    require(impact["devices"] == 1 and impact["items"][0]["mgmt"] == edge and impact["potential_macs"] == 1,
            "Impact drift")
    redundancy = call("swtele_redundancy", {"batch": latest, "target": edge})
    # The lab has two selected members, but no LACP peer state or link speeds.
    group, = redundancy["result"]["items"]
    require(group["port"] == "port-channel101" and group["active"] == group["members"] == 2,
            "Lost observed aggregate members")
    require(redundancy["status"] == "partial"
            and {"lacp_unverified", "capacity_unknown"} <= set(redundancy["result"]["gaps"]),
            "Selected members were treated as verified protection")
    for port, operation in [("Po999", "redundancy"), ("GE1/0/18", "dependencies")]:
        query = {"batch": latest, "target": edge, "maintenance": True, "port": port, "vlan": 171}
        if port == "Po999":
            query["each-member"] = True
        unresolved = call("swtele_impact", query)
        follow, = unresolved["next_actions"]
        params = follow["arguments"]
        require(unresolved["status"] == "partial" and follow["operation"] == "swtele." + operation
                and params["batch"] == latest and params["device-key"] == link["from"]["device_key"]
                and set(params) <= {"batch", "device-key", "environment"}, "Missing port was retried or broadened")
        inventory = call("swtele_" + operation, params)["result"]
        require(inventory["items"] and inventory["device_key"] == params["device-key"]
                and "198.51.100." not in json.dumps(inventory), "Key-only lookup lost scope or disclosed a host")
    target = host["IPS"][0]
    native = host["native"](cli, env, "diag", target, "--symptom", "loss", "--compare", earlier,
                            "--batch", latest, "--limit", "20")
    doc = call("swtele_diagnose", {"target": target, "symptom": "loss", "compare": earlier, "batch": latest})
    require(all(doc["result"][k] == native[k] for k in ("review", "summary", "checks", "hypotheses")),
            "CLI and MCP disagree on evidence")
    require(doc["status"] == "partial" and doc["result"]["review"]["status"] == "incomplete",
            "Missing comparison evidence must not prove recovery")
    ambiguous = call("swtele_diagnose", {"target": "192.0.2.99"})
    require(ambiguous["status"] == "partial" and ambiguous["result"]["gaps"], "Expected ambiguous ARP")
    action, = ambiguous["next_actions"]
    params = action["arguments"]
    require(action["operation"] == "swtele.locate" and params.get("batch") == latest
            and params.get("targets") == ["02:00:00:00:00:71", "02:00:00:00:00:72"]
            and params.get("why") and params.get("vlan") == 171 and "target" not in params,
            "Conflicting ARP must offer one pinned read of both MAC addresses")
    rows = call("swtele_locate", params)["result"]
    require([r["access"][0]["device"] for r in rows] == list(host["DEVICES"])
            and all(r["level"] == "exact" for r in rows), "Failed to replay the MAC comparison")
    step = doc["next_actions"][0]
    require(step["operation"] == "swtele.port" and step["arguments"]["batch"] == latest
            and step["arguments"]["port"] == "Ethernet1/7" and step["arguments"]["select"] == ["ip=" + edge],
            "Confirmed attachment did not lead to the same port")
    call("swtele_port", step["arguments"])
    missing = call("swtele_triage", {"decisions": True})
    require(missing["issues"][0]["code"] == "decisions_unavailable", "Absent watch became zero decisions")


def verify_finding(host, cli, env, call, page, diagnosis, earlier, latest):
    item = page["result"]["items"][0]
    fact, = item["measurements"]
    require(fact["metric"] == "crc" and fact["previous"]["counter"] == 3 and fact["current"]["counter"] == 13
            and fact["delta"] == 10 and fact["elapsed_seconds"] == 300, "Incorrect CRC or sample clock")
    for op in ("swtele_intent", "swtele_drift"):
        config_args = {"target": item["mgmt"], "port": item["port"], "device-key": item["device_key"],
                       "batch": latest}
        if op == "swtele_intent":
            config_args["compare"] = earlier
        report = call(op, config_args)
        current = report["result"]["current"]
        require(report["status"] == "partial" and report["result"]["gaps"] and "values" not in current,
                "Uncollected configuration became usable")
        require(current["batch"] == latest and current["device_key"] == item["device_key"],
                "Configuration target changed")
        require(item["mgmt"] not in json.dumps(report), "Address escaped from configuration query")
    hypothesis = diagnosis["result"]["hypotheses"][0]
    require(hypothesis["code"] == "physical_link" and hypothesis["support_ref"]["issue_key"] == item["key"],
            "Untraceable hypothesis")
    actions = diagnosis["next_actions"]
    linked = [actions[i] for i in hypothesis["action_indexes"]]
    require(len(linked) == len({json.dumps(a, sort_keys=True) for a in linked}), "Duplicate verification step")
    measured = None
    for step in linked:
        operation, args = step["operation"], step["arguments"]
        require(operation in {"swtele.port", "swtele.intent", "swtele.drift", "swtele.trend", "swtele.measurement", "swtele.dependencies"}
                and args["batch"] == latest, "Unexpected effect or batch")
        doc = call(operation.replace(".", "_"), args)
        require(doc["status"] in ("ok", "partial"), f"Invalid follow-up for {operation}")
        if operation == "swtele.measurement":
            require(args["compare"] == earlier and args["device-key"] == item["device_key"], "Loose comparison")
            measured = doc
        elif operation in ("swtele.intent", "swtele.drift"):
            require(args["device-key"] == item["device_key"], "Unbound port configuration")
            require(doc["status"] == "partial" and doc["result"]["gaps"], "Missing intent became a match")
            require("mgmt" not in json.dumps(doc["result"]), "Address exposed in configuration lookup")
        elif operation == "swtele.port":
            require(fact["current"]["device_key"] == doc["result"][0]["device_key"], "Device changed")
            refs = doc["result"][0]["observations"]
            require(any(r["dimension"] == "counters" and r["observed_at"] == fact["current"]["observed_at"]
                        and r["batch"] == latest for r in refs), "Missing counter reference")
    native = host["native"](cli, env, "measurement", item["mgmt"], "--batch", latest, "--compare", earlier,
                            "--metric", "crc", "--port", item["port"], "--device-key", item["device_key"])
    require(measured and native == measured["result"] == fact, "Measurement differs between entry points")
    sizes = [len(json.dumps(doc, ensure_ascii=False).encode()) for doc in (page, diagnosis, measured)]
    require(all(n <= limit for n, limit in zip(sizes, [16384, 65536, 4096])), "Lab response budget exceeded")
    print("One-item triage, diagnosis and measurement bytes", *sizes)


def verify_device_grants(host, binary, lab, cli, env, snapshot, expect_denial):
    # The file timestamp is deliberately not an observed configuration clock.
    source = host["swtele_actions"].environment_dir(lab) / "artifacts" / "backups"
    source.mkdir()
    for name, address in zip(host["DEVICES"], host["HOSTS"]):
        (source / f"{name}-{address}.txt").write_text(
            f"hostname {name}\ninterface Ethernet1/7\n  description PRIVATE-LAB\n"
            "  switchport mode access\n  switchport access vlan 171\n")
    snapshot_id = host["stdio_client"].local_import("swtele", env, source, cli=cli)["result"]["snapshot"]
    built = host["native"](cli, env, "ledger", "build", "--snapshot", snapshot, "--config-snapshot", snapshot_id)
    require(built["configured"] == 2, "Could not pair both configuration snapshots")
    target = host["HOSTS"][1]
    params = {"target": target, "batch": built["batch"]["batch"]}
    with host["mcp_service"](binary, lab, env, "") as (reader, _):
        reader.denied("swtele_device_detail", params)
        safe = reader.call("swtele_device", params)
        require(safe["result_version"] == 2 and safe["result"][0]["interfaces"], "Expected device summary")
        intent = reader.call("swtele_intent", {**params, "port": "Ethernet1/7"})
        require(intent["status"] == "partial" and intent["result"]["current"]["time_basis"] == "file_mtime",
                "File timestamp treated as observed configuration")
        encoded = json.dumps([safe, intent])
        require(target not in encoded and "PRIVATE-LAB" not in encoded, "Private device data exposed")
    with host["mcp_service"](binary, lab, env, "sensitive_read") as (reader, _):
        require("swtele_device_detail" in reader.tools(), "Missing authorized detail operation")
        reply = reader.send("tools/call", {"name": "swtele_device_detail", "arguments": params})
        detail = reply["structuredContent"]
        if expect_denial:
            require(reply.get("isError") and detail["status"] == "denied" and detail["result"] is None
                    and detail["issues"][0]["code"] == "permission_denied", "Recheck host grant propagation")
            print("Known host gap reproduced: HTTP did not forward sensitive_read to the registry")
            return
        require(not reply.get("isError") and detail["status"] in ("ok", "partial"),
                "Authorized device.detail failed, check host sensitive_read propagation")
        require("PRIVATE-LAB" in json.dumps(detail["result"][0]["config"]), "Missing authorized structured detail")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Matching net-mcp source")
    parser.add_argument("--host", type=Path, required=True, help="net-mcp executable")
    parser.add_argument("--cli", type=Path, default=Path("bin/swtele"))
    parser.add_argument("--expect-http-detail-denied", action="store_true",
                        help="Reproduce a host missing the managed sensitive_read grant")
    args = parser.parse_args()
    cli, binary = args.cli.resolve(strict=True), args.host.resolve(strict=True)
    scripts = args.source.resolve(strict=True) / "scripts"
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(scripts))
    host = runpy.run_path(str(scripts / "verify-swtele.py"))
    os.environ.pop("GATEWORK_VERIFY_TRACE", None)
    # Keep the managed control socket under the macOS path limit.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="sw-mcp-") as tmp:
        for transport in ("stdio", "http"):
            os.environ["GATEWORK_VERIFY_TRANSPORT"] = transport
            lab = Path(tmp).resolve() / transport
            env, records = host["seed"](lab, cli)
            if transport == "stdio":
                compact(binary, env, host["stdio_client"].Session)
            with host["mcp_service"](binary, lab, env, "") as (client, _):
                compare(host, client, cli, env, records)
            print(f"{transport} CLI parity, pagination, diagnosis and missing evidence passed")
            expect_denial = transport == "http" and args.expect_http_detail_denied
            verify_device_grants(host, binary, lab, cli, env, records[-1]["snapshot"], expect_denial)
            if not expect_denial:
                print(f"{transport} device summary, ordinary denial and authorized detail passed")


if __name__ == "__main__":
    main()
