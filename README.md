# Signature Locator

IDA Pro 内存特征码（Pattern / Signature）智能定位与多语言扫描代码生成插件。

---

## ✨ 核心特性

- **灵活的输入方式**：
  - **支持反汇编选中**：在反汇编视图中选中指令或机器码，右键快速提取。
  - **支持自由手动输入**：无强制长度限制，可自由手动输入或粘贴任意长度的特征码进行搜索。
- **丰富的通配符支持**：支持 `XX`、`??`、`?`、`**` 作为通配字节。
- **智能字节提取**：匹配成功后自动提取真实内存中通配符位置对应的字节（例如动态偏移量、虚表地址等）。
- **多语言代码一键导出**：支持直接导出并复制 **C / C++**、**Python**、**Go**、**Rust** 4 种语言的完整特征码扫描函数实现与调用代码。
- **统一结果格式**：
  ```c
  typedef struct {
      unsigned char* bytes; // 提取出的 xx 对应字节
      int count;            // xx 数量
      void* address;        // 匹配到的首字节地址
  } MatchResult;

  MatchResult r = pattern_scan(hNtdll, size, pattern);
  ```

---

## 🚀 使用方法 (Usage)

### 1. 触发插件
- **方式一（选区触发）**：在反汇编视图中选中目标机器码，右键菜单中点击 **Signature Locator**。
  <br>
  <img width="882" height="710" alt="image" src="https://github.com/user-attachments/assets/45c7c1a0-a718-480b-b1dc-68da47e5d58c" />
- **方式二（手动输入）**：直接在光标所在处右键触发，可修改、追加或直接粘贴完整特征码（无长度限制）。

### 2. 编辑特征码与通配符
在弹出的输入框中，将需要模糊匹配的字节替换为 `XX` 或 `??`：
<br>
<img width="1126" height="126" alt="image" src="https://github.com/user-attachments/assets/d7c79502-fa33-42d2-8a42-9042c16f091a" />
<br>
<img width="430" height="229" alt="image" src="https://github.com/user-attachments/assets/fd812017-d51d-494c-bd88-98fc3eaaa70e" />
<br>
<img width="553" height="145" alt="image" src="https://github.com/user-attachments/assets/287889cc-7a12-4095-b145-7727f3b8f4b7" />

### 3. 代码生成与复制
定位完成后，将自动弹出代码导出窗口：
- **查看与复制 XX 字节**：实时展示匹配到的真实字节。
- **一键快捷复制**：点击顶部「📋 复制 C / Python / Go / Rust 代码」快速复制。
- **多语言预览**：可在标签页中查看完整实现，并选择复制「完整实现与示例」或「仅单行调用片段」。
- 控制台（Output window）同时同步输出所有命中地址及各语言调用代码。

---

## 📦 安装方法 (Installation)

将 `main.py` 放入 IDA Pro 的 `plugins` 目录下即可，重启 IDA 或直接在 IDA 中执行该脚本。
