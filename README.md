# P106-100 PCIe 2.0 x16 Unlocker (No Watchdog / Keep P8 Idle)

Mở khóa băng thông **PCIe 1.1 x16 ➔ PCIe 2.0 x16 (`5.0 GT/s x16`)** cho card mining **NVIDIA P106-100 (`10DE:1C07`)** chạy hybrid xuất hình qua iGPU trên Windows 10/11 x64 — **không cần watchdog chạy ngầm**, **không giằng co khựng hình**, và **vẫn giữ chế độ tiết kiệm điện idle `P8` (~7 W)**.

---

## Hiệu năng đo thực tế (CUDA 64 MB Pinned Memory, P106-100)

| Trạng thái | Tốc độ PCIe | Host ➔ GPU (H2D) | GPU ➔ Host (D2H) | Idle Power (`P8`) |
| :--- | :---: | :---: | :---: | :---: |
| Mặc định (Gen1 x16) | `2.5 GT/s x16` | `3.31 GB/s` | `3.27 GB/s` | `~7 W` |
| **Sau khi mở (Gen2 x16)** | **`5.0 GT/s x16`** | **`6.49 GB/s`** | **`6.51 GB/s`** | **`7.36 W`** |

*(Gần gấp đôi băng thông truyền nhận qua bus PCIe — cải thiện rõ nhất ở chế độ xuất hình hybrid qua iGPU, game FPS cao hoặc game tràn VRAM).*

---

## Nguyên lý hoạt động (tại sao không cần watchdog chạy ngầm?)

1. **Lớp driver (`nvlddmkm.sys` + Registry):**
   - Thêm 3 khóa Registry chính thức của NVIDIA Resource Manager (`RMPcieLinkSpeed=1`, `RmForceEnableGen2=1`, `RmEnableGen2=1`) để driver bật `0x2241C` (`0x81`) và xóa cờ `GEN2_DIS` trên `0x8841C`.
   - Patch đúng **1 byte** bằng nhận diện mẫu (pattern-matching, kiểm tra duy nhất 1 vị trí khớp) trong nhánh `bifChangeBusSpeed` của `nvlddmkm.sys` (`je Gen1` ➔ `je Gen2`), cập nhật lại PE Checksum và tự ký Test Signing trên máy người dùng (kèm bản sao lưu gốc và tự động rollback nếu nạp lỗi).
   - Nhờ vậy, **chính driver NVIDIA sẽ luôn giữ tốc độ PCIe ở `5.0 GT/s`**, không kéo tụt về `2.5 GT/s` khi chạy FurMark, chơi game, khởi tạo CUDA hay chuyển `P8 ↔ P0`.
2. **Lớp phần cứng sau khi bật máy (`kick` 1 giây lúc đăng nhập):**
   - Khi tắt/bật nguồn hoàn toàn, hai thanh ghi tạm `0x8872C` và `0x88610` reset về `0`.
   - Một tác vụ Task Scheduler (`P106_Gen2_Once_AtLogon`) chạy đúng **~1 giây** sau khi đăng nhập 5 giây để mở lại 2 thanh ghi tạm này qua `WinRing0x64.sys` + `ThrottleStop.sys`, kích `Link Retrain` lên `Gen2 x16`, rồi **lập tức dừng và xóa sạch 2 driver tạm** trước khi thoát.

---

## Yêu cầu hệ thống

- **GPU:** NVIDIA **P106-100 (`PCI\VEN_10DE&DEV_1C07`)** (khuyên cắm thẳng khe PCIe x16 của CPU, xuất hình hybrid qua iGPU/card phụ).
- **Driver NVIDIA:** Đã cài bản driver mod cho P106-100 (đã kiểm chứng trên **417.22 WHQL** và **581.94**; với các nhánh 4xx/5xx khác, script tự dò cấu trúc hàm Pascal — nếu không khớp duy nhất 1 vị trí sẽ từ chối patch an toàn).
- **Windows:** Windows 10/11 64-bit, **Secure Boot TẮT**, **Test Signing BẬT** (`bcdedit /set testsigning on` rồi restart trước khi cài).
- **Python:** Python 3.8+ (tích hợp *Add Python to PATH*, chỉ dùng thư viện chuẩn — không cần `pip install`).
- **Thư mục `drivers/`:** Chứa `WinRing0x64.sys` và `ThrottleStop.sys` (từ `skbskhud/p104-unlock-v3` / `kagenouReal/P2UNLOCK`).

---

## Hướng dẫn sử dụng nhanh

1. Kiểm tra đã bật Test Signing (CMD/PowerShell Admin):
   ```bat
   bcdedit /set testsigning on
   ```
   *(Khởi động lại máy nếu mới bật lần đầu).*
2. Chuột phải **[Install-P106-Gen2.cmd](Install-P106-Gen2.cmd)** ➔ **Run as administrator**.
   Script sẽ tự dò PnP ID, khóa Registry, đường dẫn `nvlddmkm.sys`, sao lưu bản gốc vào `backup\nvlddmkm.sys.orig.bak`, patch 1 byte + ký chứng chỉ nội bộ, tạo Task tự chạy 1 giây khi đăng nhập, và đo băng thông kiểm chứng ngay.
3. Kiểm tra lại bất cứ lúc nào: chuột phải **[Status-P106-Gen2.cmd](Status-P106-Gen2.cmd)** ➔ **Run as administrator**.
4. Nếu sau khi bật máy muốn kích lại thủ công (không dùng tự động): chạy **[Enable-P106-Gen2-Once.cmd](Enable-P106-Gen2-Once.cmd)** quyền Admin.
5. Gỡ bỏ hoàn toàn và quay về driver WHQL gốc: chuột phải **[Uninstall-P106-Gen2.cmd](Uninstall-P106-Gen2.cmd)** ➔ **Run as administrator**.

---

## Cảnh báo & Giới hạn (Đọc kỹ trước khi dùng)

- **Không dành cho game có Anti-Cheat kernel khắt khe:** Vì yêu cầu `testsigning = Yes`, các anti-cheat như Vanguard (Valorant), FACEIT hoặc một số game EAC/BattlEye có thể từ chối chạy.
- **Windows Defender / Antivirus:** `WinRing0x64.sys` và `ThrottleStop.sys` là driver đọc/ghi phần cứng cấp thấp (BYOVD) nên có thể bị phần mềm diệt virus gắn cờ. Chúng chỉ được nạp trong **~1 giây** lúc chạy `kick`/`status` rồi bị dừng & xóa ngay lập tức.
- **Không flash VBIOS, không đốt fuse:** Toàn bộ ghi BAR0 đều nằm trên thanh ghi tạm (volatile). Trường hợp xấu nhất nếu card bị rớt khỏi bus PCIe, chỉ cần tắt máy, rút dây nguồn 30 giây rồi bật lại.
- **Sử dụng hoàn toàn tự chịu trách nhiệm** trên phần cứng thuộc quyền sở hữu của bạn.

---

## Ghi nhận nguồn (Credits)

- Cơ chế mở khóa thanh ghi BAR0 Pascal (`0x8872C / 0x2241C / 0x8841C / 0x8C040 / 0x88610`) và driver BYOVD được tham khảo từ cộng đồng nghiên cứu P104-100: [`skbskhud/p104-unlock-v3`](https://github.com/skbskhud/p104-unlock-v3) và [`kagenouReal/P2UNLOCK`](https://github.com/kagenouReal/P2UNLOCK).
- Dự án này tối ưu riêng cho **P106-100 (`10DE:1C07`)** bằng phương pháp patch 1 byte `bifChangeBusSpeed` trong `nvlddmkm.sys` kết hợp 1-shot logon kick để loại bỏ hoàn toàn watchdog chạy ngầm.

---

## English Quick Summary

Standalone Windows x64 tool to unlock **PCIe 2.0 x16 (`5.0 GT/s`, ~6.5 GB/s real H2D/D2H)** on **NVIDIA P106-100 (`10DE:1C07`)** mining cards without a background watchdog while preserving **P8 idle (~7 W)**:
1. Requires **Test Signing ON** (`bcdedit /set testsigning on`), Python 3.8+, and Administrator privileges.
2. Run `Install-P106-Gen2.cmd` as Administrator to back up `nvlddmkm.sys`, apply a strictly pattern-verified 1-byte patch in `bifChangeBusSpeed` (`je Gen1` ➔ `je Gen2`), self-sign locally, set NVIDIA's Gen2 Registry policy keys, and register a 1-second silent logon task (`P106_Gen2_Once_AtLogon`) that re-latches `0x8872C`/`0x88610` after cold boots and immediately stops & deletes temporary `WinRing0`/`ThrottleStop` services.
3. Run `Uninstall-P106-Gen2.cmd` as Administrator anytime to remove the task, Registry keys, and restore the original WHQL `nvlddmkm.sys`.
