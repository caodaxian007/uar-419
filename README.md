# UAR ARM64 移植骨架 — MT6771 / 4.19.191 / B-slot

CVE-2026-143204（TCP ofo 红黑树 UAF）+ CVE-2026-143466（IPV6_ADDRFORM → pinet6 UAF）
的 ARM64/Android 移植骨架。偏移表为 boot_b 实证提取，非猜测。

## 现状

| 阶段 | 状态 | 说明 |
|---|---|---|
| 偏移提取 | ✅ 完成 | 373 项 offsetof/sizeof，kbuild 交叉编译提取，与 e 的 74 项表交叉验证 ALL PASS |
| slab 归属 | ✅ 完成 | 堆喷命门已查实（见下） |
| 触发骨架 | ✅ 完成 | 143204 双序列 + 143466 ADDRFORM，真机时序待调 |
| 泄露骨架 | ✅ QEMU 跑通 | sim42：slide=0x0；`skb->sk->sk_data_ready` 读路径 + order-3 frag page 重占 pipe bufs |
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
| `inet_sock.pinet6` | 0x2d0 | 143466 命门 |
| `tcp6_sock.inet6` | 0x848 | ipv6_pinfo 起点（UAF 对象） |
| `sock.sk_data_ready` | 0x290 | KASLR 泄露锚点 |
| `cred.uid` / `.security` | 0x4 / 0x78 | 落地（与 e 表一致） |

## ★ 堆喷命门（4.19 专用 slab）

| 对象 | slab | 后果 |
|---|---|---|
| `sk_buff` (232B) | `skbuff_head_cache` | 143204 占位**只能用其它 skb**，msg_msg/pipe 无效 |
| `tcp6_sock` (2280B) | `"TCPv6"` proto slab | 143466 占位需新 TCPv6 socket |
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
3. **任意读写原语**：UAF 占位后升级（143204 走 skb data 指针伪造；143466 走
   `ipv6_pinfo` 清理路径的 `list_del`/`kfree_skb`）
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
