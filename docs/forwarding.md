# 用运行转发表查询跨网关路径

`swtele path <源 IP> <目的 IP>` 先给出端点和结论。跨网关时，每个“三层”分支显示设备、VRF、查询地址、最长匹配前缀、出口及停止位置。`--detail` 增加路由来源、采样时间及接入链路的健康信息。`--format json` 中，`from_branches` 和 `to_branches` 是两端接入段，`routes[].steps` 和 `routes[].stop` 是中间的三层证据。

两端地址位于不同租户或有地址重叠时，分别指定 `--src-scope` 和 `--dst-scope`，或使用 `--src-vrf` 和 `--dst-vrf`。例如 `swtele path 192.0.2.10 203.0.113.10 --src-vrf blue --dst-vrf green`。查询会保留两端范围，在明确的跨域转发步骤缺失处标出断点。

## 快照输入

从设备实际运行的 FIB 或已选 RIB 导出可选的 `forwarding.json`。在构建批次时用 `--forwarding FILE` 指定它。顶层键是对应设备的管理地址，每个设备可以有多个 VRF。每个设备和 VRF 的 IPv4 表只出现一次。

```json
{
  "192.0.2.1": [
    {
      "vrf": "blue",
      "family": "ipv4",
      "observed_at": "2026-05-01T08:01:00Z",
      "coverage": "complete",
      "entries": [
        {
          "prefix": "203.0.113.0/24",
          "protocol": "ospf",
          "installed": true,
          "next_hops": [
            {"action": "via", "address": "198.51.100.2", "interface": "Ethernet1/1"}
          ]
        }
      ]
    }
  ],
  "192.0.2.2": [
    {
      "vrf": "blue",
      "family": "ipv4",
      "observed_at": "2026-05-01T08:01:15Z",
      "coverage": "complete",
      "entries": [
        {
          "prefix": "203.0.113.0/24",
          "protocol": "connected",
          "installed": true,
          "next_hops": [{"action": "connected", "interface": "Vlan100"}]
        }
      ]
    }
  ]
}
```

```sh
swtele cache import ./snapshots
swtele ledger build --snapshot SNAPSHOT_ID --forwarding ./forwarding.json
swtele path 192.0.2.10 203.0.113.10 --batch BATCH_ID
swtele path 192.0.2.10 203.0.113.10 --batch BATCH_ID --detail
```

`observed_at` 填实际采样时间并带时区。默认路由域写 `"default"` 或 `""`。`coverage` 为 `complete` 表示该 VRF 整张表已覆盖，可用空的 `entries` 记录确实无路由。截取的若干前缀应标为 `partial`，查询会指出无法核实最长匹配。`failed`、`unsupported`、`not_requested` 搭配空数组，表示未取得可用表。

设备能给出安装状态时填 `installed`，查询仅使用已安装的条目。只有路由选择结果时填 `selected`，输出注明 RIB，端到端转发仍待核实。同一前缀的等价下一跳全部保存在 `next_hops`，分支分别展示。

| action | 导入字段 | 本跳含义 |
| --- | --- | --- |
| via | address、interface | 下一跳位于该出口，寻找拥有此地址的受管接口 |
| recursive | address，可选 vrf | 在本机用指定地址递归解析下一跳 |
| lookup | vrf | 在本机指定 VRF 继续查当前目的 |
| connected | interface | 目的在直连网段，或递归下一跳位于此出接口 |
| local | interface | 交给本机拥有该 IP 的接口 |
| discard | 无 | 命中丢弃路由，停止 |

互联接口有双向邻接时，按对端设备和端口核对下一跳。对端为已观测到地址的三层接口时，下一跳必须属于该口。地址不符时分支停在当前出口。通过二层网段关联时，还要求 VRF 和站点一致，且出口只匹配一个受管接口。到达直连网段后，继续核对目的接入口所属网关和接口。缺少路由、采样超出批次关联窗口、环路以及无法唯一关联的下一跳均保留已知步骤和具体停止原因。每次查询最多展示 64 个分支，每条分支最多 64 次查询。

## 历史重放

导入时，规范化的转发表和原采样时间随设备保存在批次中，每台有转发表的设备在清单中记录 `forwarding_sha256`。按批次读取文件台账或 SQLite 历史时会核对这些摘要；即使输入文件已覆盖或移走，也能重放原表。导入新快照可更新整张表。在线刷新其他维度会保留同一设备已知表的原时间，更新后的接入口或其他路由器采样若与该表相隔过久，该分支会给出时间窗口提示。历史转发表随批次的设备记录裁剪。
