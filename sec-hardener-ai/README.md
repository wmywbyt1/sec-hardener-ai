# SecHardener-AI

一个基于本地快照分析的 Linux 安全配置审计辅助工具，利用 AI 提供智能的安全建议。

## 简介
SecHardener-AI 是一款轻量级的 Linux 系统安全审计工具。它通过自动化采集系统的关键安全配置（如 SSH、网络端口、登录日志），利用多模型 AI (Gemini, OpenAI, ZhipuAI) 进行语义分析，识别潜在的安全风险并提供针对性的加固建议，并支持将报告自动推送至工作群。

## 主要功能
- **智能数据采集：** 支持 SSH 配置扫描、网络端口枚举，并自动适配 `/var/log/auth.log`、`/var/log/secure` 或 `journalctl` 进行深度日志采集。
- **多模型 AI 驱动分析：** 支持接入 Gemini、OpenAI (GPT-4o)、智谱 AI (GLM-4) 进行深度语义分析，识别暴力破解、权限风险和合规性问题。
- **自动化告警：** 支持将生成的 Markdown 审计报告通过 Webhook 自动推送至钉钉或飞书群组。
- **标准化输出：** 生成结构化的 JSON 审计报告，便于集成到自动化运维流程（如 Ansible, CI/CD）中。
- **CLI 接口：** 简洁的命令行使用方式，支持通过参数灵活切换 AI 提供商。

## 快速开始

### 1. 准备环境
确保已安装必要的 Python 依赖：
```bash
pip install google-generativeai openai zhipuai requests
```

设置对应的 API Key：
```bash
# Gemini
export GOOGLE_API_KEY='your_gemini_key'
# OpenAI
export OPENAI_API_KEY='your_openai_key'
# 智谱 AI
export ZHIPU_API_KEY='your_zhipu_key'
```

### 2. 运行审计
使用命令行执行审计并指定模型提供商（默认为 gemini）：
```bash
# 使用默认 Gemini 并输出文件
python3 main.py --provider gemini --output audit_report.json

# 启用钉钉/飞书告警
python3 main.py --webhook 'YOUR_WEBHOOK_URL' --platform 'dingtalk'
```

更多配置请参考帮助：`python3 main.py --help`

## 许可证
MIT License
