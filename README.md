# UAR ARM64 移植骨架 — MT6771 / 4.19.191 / B-slot

CVE-2026-143204（TCP ofo 红黑树 UAF）+ CVE-2026-143466（IPV6_ADDRFORM → pinet6 UAF）
的 ARM64/Android 移植骨架。偏移表为 boot_b 实证提取，非猜测。

## 现状

| 阶段 | 状态 | 说明 |
|---|---|---|
| 偏移提取 | ✅ 完成 | 373 项 offsetof/sizeof，kbuild 交叉编译提取，与 e 的 74 项表交叉验证 ALL PASS |
| slab 归属 | ✅ 完成 | 堆喷命门已查实（见下） |
| 触发骨架 | ✅ QEMU 跑通 | 143204 双序列 + 143466 ADDRFORM 触发池（300 父 / 600 子），真机时序待调 |
| 143466 pinet6 UAF | ✅ QEMU 验证可达 | sim54：父释放后 TCPv6 页被 UDS 32KB dgram 重占；`TCP_CONGESTION` → `INET_ECN_dontxmit` 经悬挂 pinet6 写 `np->tclass`，回收 dgram 捕获 195 个 0xFC 写痕（全部对齐 13 槽位）；4.19 `tcp_v4_destroy_sock` 无 `inet6_destroy_sock`，`pktoptions` free 原语不可达（详见下） |
| 泄露骨架 | ✅ QEMU 跑通 | sim42/sim52：slide=0x0 / KASLR slide=0x188d000000；`skb->sk->sk_data_ready` 读路径 + order-3 frag page 重占 pipe bufs |
| cred 落地 | ✅ QEMU 跑通 | sim42 stage=3：`CONFIG_SLAB_MERGE_DEFAULT=n` 下走路径 B（key spray 重占 B head → shinfo.frag_list → fake cred → `revert_creds`） |
| 竞态稳定化 | ⚠️ 仿真通过 | QEMU 4 vCPU 竞态可复现；真机时序待调 |

## 偏移表

- `zyb419_uar_offsets.h` — 377 个宏（C 直接 include）
- `zyb419_uar_offsets.json` — 全量 + slab 归属 + 位域注记
- `uar_offs.c` — 提取器源码（可 `make offs-check` 重建验证）

关键值：

| 项 | 偏移 | 含义 |
|---|---|---|
| `tcp_sock.out_of_order_queue` | 0x760 | 143204 ofo 树根 |
| `tcp_sock.ooo_last_skb` | 0x768 | 143204 UAF 写点 |
| `sk_buff.rbnode` | 0x00 | 被写坏的红黑树节点 |
| `inet_sock.pinet6` | **0x320**（二进制实测） | 143466 命门（源码构建值 0x2d0 偏小 0x50，勿用） |
| `tcp6_sock.inet6` | **0x8c8**（2408-160） | ipv6_pinfo 起点（UAF 对象；源码构建值 0x848 同上偏差） |
| `ipv6_pinfo.tclass` | 0x51 | 4.19 可达 pinet6 写点 |
| `sock.sk_data_ready` | 0x290 | KASLR 泄露锚点 |
| `cred.uid` / `.security` | 0x4 / 0x78 | 落地（与 e 表一致） |

## ★ 堆喷命门（4.19 专用 slab）

| 对象 | slab | 后果 |
|---|---|---|
| `sk_buff` (232B) | `skbuff_head_cache` | 143204 占位**只能用其它 skb**，msg_msg/pipe 无效 |
| `tcp6_sock` (目标 2408B) | `"TCPv6"` proto slab（order-3/32KB，slab_size=0x980，13 槽） | 143466 占位需新 TCPv6 socket |
| `cred` (168B) | `cred_jar` | 不能用 kmalloc-192 对象冒充 |
| `file` (256B) | `filp` | 同上 |
| `msg_msg` / `pipe_bufs` / `sk_filter` | kmalloc | 只有这些能走通用桶 |

## 提权路线约束

`CONFIG_STATIC_USERMODEHELPER=y` → `/system_ext/bin/aee_core_forwarder`
**modprobe_path/core_pattern 路线锁死**，落地走 cred 直写（复用 e 的偏移与语义，
4.19 `cred->security` 单 blob 直取，无 SELINUX_BLOB_SIZES）。

KASLR 适配：leak 解除 slide 后，经 pipe 的 `PIPE_BUF_FLAG_CAN_MERGE` 向同一数据页
追加写入 slide 正确的 fake skb/cred（二段写入）；`UAR_KASLR_MAX` 放宽到 arm64 39-bit
VA 的实际随机化范围（~256GB）。QEMU 开启 KASLR（实测 slide≈0x106f800000）已验证 stage=3。

目标内核 `CONFIG_SYSVIPC=n` 且 `CONFIG_SLAB_MERGE_DEFAULT=n`，上游 msg_msg
重占 fclone 槽的路线不可用，故 `land_cred.c` 实现路径 B：`add_key`(1000B payload)
重占 B head（kmalloc-1024），在 shinfo.frag_list 指向 pipe 数据页内预埋的 fake
skb/cred；`close(aux_rx)` 触发 `skb_release_data → kfree_skb_list → destructor
= revert_creds(fake)`。QEMU 实测 `sizeof(sk_buff)=248`（users@0xf4、
fclone_ref@fake+0xf8），fake_tsec 需置于可写 `.data`（rodata 会触发 RO write oops）。

## 143466（pinet6 UAF）4.19 适配结论

`IPV6_ADDRFORM` 转族后 `listen/accept` 出的 IPv4 子 socket 由 `sk_clone_lock`
拷贝父 socket 的 `inet_sk(sk)->pinet6`（指向父 `tcp6_sock + 0x8c8`），父子共享
同一 `ipv6_pinfo`；父关闭后该指针悬挂。

- **已验证可达（sim54）**：对子 socket `setsockopt(TCP_CONGESTION, "reno")`
  → `tcp_reinit_congestion_control` → `INET_ECN_dontxmit` →
  `inet6_sk(sk)->tclass &= ~3`。控制 0xFF 的 UDS dgram payload 被 0xFF→0xFC
  改写，且偏移全部落在 `slot*0x980 + 0x8c8 + 0x51`（13 个槽位全部命中），
  证明触发池 + slab 页重占 + 悬挂 pinet6 解引用整条链路在 4.19 成立。
- **参考仓库的 5.x 落地路线在 4.19 不可用**：5.x 参考依赖子 socket close →
  `inet6_destroy_sock()` 对 `np->pktoptions` 调 `kfree_skb`；但 4.19 转族后
  子 socket `sk_prot=tcp_prot`，销毁走 `tcp_v4_destroy_sock`（无
  `inet6_destroy_sock`，仅 `tcp_v6_destroy_sock` 才调），故 `pktoptions` 原语
  不可达，4.19 上该 UAF 仅暴露 `tclass` 单字节掩码写。
- **偏移表偏差备忘**：`zyb419_uar_offsets.h` 由上游 `.config` 构建，`struct sock`
  比目标二进制小 0x50（720 vs 800），故 `inet_sock` 内偏移及 `tcp6_sock`
  大小不可直接套用；本文宏以目标二进制反汇编 / sysfs slab 实测为准
  （另：`sk_buff.users` 实测 0xf4 而非 0xe4）。

## 构建

```sh
make CROSS=aarch64-linux-gnu-     # 产出静态 aarch64 ELF: uar419
adb push uar419 /data/local/tmp/
adb shell /data/local/tmp/uar419 both
```

门控与 `zyb_local.sh` 同款（uname 4.19.191 + 构建指纹 8b0fea93c9a3）。

## 待办（真机移植的剩余工作量）

1. **ofo 灌入**（1-2 天，最大不确定项）：乱序 TCP 段注入使 `ooo_last_skb` 指向目标 skb
2. **ARM64 竞态调优**：x86 PoC 时序重调，NR_CPUS=8/PREEMPT=y 有利
3. **任意读写原语**：UAF 占位后升级（143204 走 skb data 指针伪造；143466 在 4.19
   上仅 `INET_ECN_*` 可达，需另寻 pinet6 消费点才能复现参考仓库的 `pktoptions` 链）
4. **KASLR leak 实装**：读 `skb->sk->sk_data_ready`（或 `pktoptions` 路径）
5. **cred 落地实装**：`kwrite` 就绪后按 `land_cred.c` 注释写 4 组字段

预计专注工时 3-5 天（含 1 的不确定性）。

## 提取器复现

```sh
# 源码树: linux-4.19.191（boot_b IKCFG config，已 olddefconfig 归一）
make -C linux-4.19.191 M=$(pwd)/uar_offs ARCH=arm64 \
     CROSS_COMPILE=aarch64-linux-gnu- uar_offs.o
aarch64-linux-gnu-readelf -sW uar_offs/uar_offs.o   # 符号 size = 偏移+1
python3 uar_offs/parse.py                            # → zyb419_uar_offsets.json
```

---

## 许可证

本仓库**原创源码、脚本、打包配置与文档**采用 [AGPL-3.0](LICENSE)（GNU Affero General Public License v3.0）授权：允许自由使用、修改与分发；若分发衍生作品或通过网络向用户提供修改后的程序交互，须同样以 AGPL-3.0 公开完整对应源码。

- **第三方物料除外**：仓库内来自上游或社区的 ELF、`.frp`、`.ko`、APK、固件镜像、偏移表及上游代码片段，版权归各自原作者，仍遵循其原许可证，**不受本仓库 AGPL 授权覆盖**。
- **不追溯**：本次变更自本提交起生效，此前已发布的版本仍按发布时的许可证有效。
- **合规边界**：仅限自有设备的授权安全研究；开源许可证不构成对任何用途合法性的保证，使用后果自负。
