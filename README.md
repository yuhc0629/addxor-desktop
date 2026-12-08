# Crypt 数据恢复密文/明文穷举分析工具（复刻版）

根据原二进制程序 `穷举.exe`（Qt6 / `CryptClass`）静态分析还原的完整源码，使用 **Python + PySide6 (Qt6)** 实现，完整复刻了原程序的界面布局、输入校验、以及“正常解密”与“穷举解密”的全部底层算法，并对原程序的多线程安全与穷举性能进行了优化。

## 目录结构

- `crypto_core.py`：核心数据恢复与变换算法引擎（无 UI 依赖，可单独调用）
- `main.py`：Qt6 (`PySide6`) 桌面界面主程序
- `test_crypto_core.py`：核心算法与端到端单元测试

## 复刻的功能与算法

### 1. 基础输入处理
- 十六进制输入校验（`[A-Fa-f0-9]{1,}`），自动按字节解析并对齐密文/明文长度（较长一方截断至较短长度）。

### 2. 正常解密（`DecryptBtn`）
- **基础加减异或**：
  - `Add`（8 / 16 / 32 位小端）：计算 `明 - 密` 及验证结果
  - `Sub`（8 / 16 / 32 位小端）：计算 `密 - 明` 及验证结果
  - `Xor`：逐字节 `密 ^ 明`
- **双步加减异或（`AddSubXor`）**：求解全部 `(k1, k2) ∈ [0x00, 0xFF]` 使 `((密 + k1) & 0xFF) ^ k2 == 明` 或 `((密 ^ k1) - k2) & 0xFF == 明`
- **移位与左旋组合（`解移位左旋`）**：
  - `左移`（跨字节比特流左移 1~7 位，匹配时兼容末字节补零差异）
  - `右移`（跨字节比特流右移 1~7 位，匹配时兼容首字节补零差异）
  - `左旋`（逐字节递进左旋，第 `i` 字节循环左移 `(i % 8) + 1` 位，重复 1~7 轮）
  - 组合：`LeftMoveAddSubXor`、`RightMoveAddSubXor`、`AddSubXor LeftMove`、`AddSubXor RightMove`、`左旋加减异或`、`加减异或左旋`
- **Rot13 前置 / 后置**：支持 `Rot13`（先对密文做 ASCII ROT13）和 `Last Rot13`（最后一步做 ROT13）后套用上述全部组合。

### 3. 穷举解密（`DecryptBtn_2`）
- 分为 **`ADD穷举结果集`**（先逐字节 `+ 0x00..0xFF`）与 **`XOR穷举结果集`**（先逐字节 `^ 0x00..0xFF`）两大结果集。
- 完整覆盖原程序的 78 条多级组合变换链（`左移`、`右移`、`左旋`、`反向字节顺序(2/4/8)`、`Rot13` 与末端 `AddSubXor`）。
- **性能优化**：内置 `FastAddSubXorIndex` 代数查表索引（一次预计算 `2×65536` 表，使穷举中的 `AddSubXor` 判定达到 O(1)），并用安全的 `QThread` + 信号机制更新 UI（支持中途停止，不卡顿、不崩溃）。

## 运行方式

```powershell
# 运行图形界面（使用已安装 PySide6 的 Anaconda Python）
C:\Users\yujia\anaconda3\python.exe main.py

# 运行单元测试
py test_crypto_core.py
```

## 可选：重新打包为单个 `.exe`

如需像原程序一样打包成独立 `.exe`，安装 PyInstaller 后运行：

```powershell
C:\Users\yujia\anaconda3\python.exe -m pip install pyinstaller
C:\Users\yujia\anaconda3\python.exe -m PyInstaller --noconsole --onefile --name 穷举 main.py
```
