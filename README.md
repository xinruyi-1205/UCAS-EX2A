# UCAS-EX2A：ROP 安全分析与防护研究

## 一、项目简介

本项目是中国科学院大学《软件与系统安全》课程实验2A，主要围绕缓冲区溢出、ROP 技术原理、ELF 二进制文件分析及系统安全防护机制开展实验研究。

### 学生信息

- 姓名：陈新
- 学校：中国科学院大学
- 班级：计算机708班
- 专业：计算机应用技术
- 课程：软件与系统安全
- 实验编号：EX2A

## 二、实验环境

| 工具 | 版本或环境 |
|---|---|
| 操作系统 | Ubuntu（WSL2） |
| GCC | 15.2.0 |
| GDB | 17.1 |
| Python | 3.14.4 |
| Git | 2.53.0 |
| glibc | 2.43（系统默认环境） |
| strace | 6.19 |
| 二进制分析工具 | checksec、readelf、objdump、nm |

## 三、实验内容

### 3.1 ret2text

- ELF 文件结构与安全保护机制分析
- 输入安全问题分析
- 安全输入程序设计
- 输入边界防护验证

### 3.2 ret2shellcode

- ELF 文件及内存段权限分析
- NX 安全保护机制研究
- 可执行栈与不可执行栈对照
- 安全防护程序设计与验证

### 3.3 ret2syscall

- 静态链接程序分析
- Linux 系统调用原理研究
- strace 系统调用观察
- 正常输入测试

### 3.4 ret2libc1

- 动态链接机制分析
- libc 共享库依赖分析
- 二进制安全保护机制分析
- 正常输入测试

### 3.5 ret2libc2

- ELF 动态链接结构分析
- 内存段权限分析
- 安全保护机制检测
- 正常输入测试

### 3.6 进阶研究：Stack Pivoting 安全原理

- 函数调用与栈帧组织机制
- GDB 正常函数调用链观察
- PIE 与 ASLR 地址随机化现象分析
- 输入长度与边界防护测试
- 控制流安全及纵深防御研究

## 四、本地实验目录结构

| 目录 | 内容 |
|---|---|
| ret2text/ | 基础案例分析与安全输入防护 |
| ret2shellcode/ | NX 防护对照研究 |
| ret2syscall/ | 系统调用原理研究 |
| ret2libc1/ | libc 共享库研究 |
| ret2libc2/ | 动态链接安全分析 |
| advanced/ | 进阶安全研究 |
| defense/ | 各案例中的防护实验源码 |
| evidence/ | 各案例中的实验记录 |

完整本地实验材料随课程作业提交，公开仓库仅包含适合公开的文件。

## 五、安全保护机制对比

| 实验案例 | RELRO | Canary | NX | PIE |
|---|---|---|---|---|
| ret2text | Partial | No | Yes | No |
| ret2shellcode | Partial | No | No | No |
| ret2syscall | Partial | No | Yes | No |
| ret2libc1 | Partial | No | Yes | No |
| ret2libc2 | Partial | No | Yes | No |
| stack_demo | Full | Yes | Yes | Yes |

## 六、防护实验源码

- ret2text/defense/safe_input.c：安全输入及长度检查。
- ret2shellcode/defense/nx_demo.c：NX 防护对照程序。
- advanced/defense/stack_demo.c：函数调用及输入边界防护程序。

## 七、实验成果

- 完成五个基础案例的安全分析与正常运行测试。
- 完成三个安全防护对照程序。
- 完成进阶栈帧分析与输入边界防护研究。
- 收集55份本地实验记录。
- 整理实验报告及三分钟实验截图演示视频。
- 建立公开 GitHub 仓库。

## 八、实验总结与局限性

通过本次实验，加深了对 ELF 文件结构、Linux 虚拟内存、动态链接、系统调用及二进制安全保护机制的理解。

实验目前主要完成安全分析、正常运行测试和防护对照验证，尚未完成全部 ROP 利用复现。实验报告如实记录实际完成情况。

## 九、参考资料

- 《软件与系统安全》课程讲义
- CTF-Wiki
- GNU GDB Documentation
- GCC Documentation

## 十、声明

本项目仅用于课程学习、安全原理研究及防护实验。所有实验均在本地教学环境中开展。
