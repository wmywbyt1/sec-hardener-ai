import os
import json
import argparse
import requests

# 延迟导入，若缺失则降级处理
try:
    import google.generativeai as genai
    HAS_GEMINI = True
except ImportError:
    HAS_GEMINI = False

try:
    from openai import OpenAI
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False

try:
    from zhipuai import ZhipuAI
    HAS_ZHIPU = True
except ImportError:
    HAS_ZHIPU = False

def get_system_snapshot():
    snapshot = {
        "ssh_config": "",
        "open_ports": "",
        "auth_log": "No logs found"
    }
    if os.path.exists("/etc/ssh/sshd_config"):
        with open("/etc/ssh/sshd_config", "r") as f:
            snapshot["ssh_config"] = f.read()
    snapshot["open_ports"] = os.popen("ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null").read()
    log_paths = ["/var/log/auth.log", "/var/log/secure"]
    for path in log_paths:
        if os.path.exists(path):
            snapshot["auth_log"] = os.popen(f"tail -n 200 {path}").read()
            break
    if snapshot["auth_log"] == "No logs found":
        snapshot["auth_log"] = os.popen("journalctl -u ssh -n 200 --no-pager").read()
    return snapshot

def analyze_snapshot(data, provider="gemini"):
    prompt = f"""
    你是一名顶级云原生安全专家。请分析以下 Linux 服务器快照，输出一份专业的安全审计报告。
    快照内容：{json.dumps(data, indent=2)}
    请按以下 JSON 格式严格输出，不要包含 Markdown 标记：
    {{
        "risks": ["具体风险描述及涉及的关键日志片段"],
        "recommendations": ["分步骤的修复命令/加固建议"],
        "severity_level": "高/中/低",
        "summary": "综合安全评级"
    }}
    """
    
    try:
        if provider == "gemini" and HAS_GEMINI and os.environ.get("GOOGLE_API_KEY"):
            genai.configure(api_key=os.environ.get("GOOGLE_API_KEY"))
            model = genai.GenerativeModel('gemini-1.5-flash')
            response = model.generate_content(prompt)
            return json.loads(response.text.replace("```json", "").replace("```", "").strip())
        
        elif provider == "openai" and HAS_OPENAI and os.environ.get("OPENAI_API_KEY"):
            client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
            response = client.chat.completions.create(
                model="gpt-4o",
                messages=[{"role": "user", "content": prompt}]
            )
            return json.loads(response.choices[0].message.content.replace("```json", "").replace("```", "").strip())
        
        elif provider == "zhipu" and HAS_ZHIPU and os.environ.get("ZHIPU_API_KEY"):
            client = ZhipuAI(api_key=os.environ.get("ZHIPU_API_KEY"))
            response = client.chat.completions.create(
                model="glm-4",
                messages=[{"role": "user", "content": prompt}]
            )
            return json.loads(response.choices[0].message.content.replace("```json", "").replace("```", "").strip())
    except Exception as e:
        return {"error": f"AI 分析失败: {str(e)}"}

    risks = ["检测到登录失败日志"] if "Failed password" in data.get("auth_log", "") else []
    return {
        "risks": risks,
        "recommendations": ["请配置有效的 API_KEY 或安装对应的 AI SDK"],
        "severity_level": "未知 (本地模式)",
        "summary": "本地基础审计完成 (未启用 AI 深度分析)"
    }

def format_markdown(report):
    md = f"### 🛡️ SecHardener-AI 安全审计报告\n"
    md += f"- **综合评级:** {report.get('severity_level', '未知')}\n"
    md += f"- **概括:** {report.get('summary', '无')}\n\n"
    md += "#### ⚠️ 风险项\n"
    for risk in report.get('risks', []):
        md += f"- {risk}\n"
    md += "\n#### 💡 加固建议\n"
    for rec in report.get('recommendations', []):
        md += f"- `{rec}`\n"
    return md

def send_webhook(webhook_url, platform, markdown_text):
    if platform == "dingtalk":
        data = {"msgtype": "markdown", "markdown": {"title": "安全审计报告", "text": markdown_text}}
    else: # feishu
        data = {"msg_type": "markdown", "content": {"text": markdown_text}}
    try:
        response = requests.post(webhook_url, json=data)
        response.raise_for_status()
        print(f"[+] 告警已发送至 {platform}")
    except Exception as e:
        print(f"[-] Webhook 发送失败: {e}")

def main():
    parser = argparse.ArgumentParser(description="SecHardener-AI: 多模型 Linux 安全审计工具")
    parser.add_argument("--output", "-o", default="analysis_report.json", help="输出报告文件名")
    parser.add_argument("--provider", "-p", choices=["gemini", "openai", "zhipu"], default="gemini", help="选择 AI 模型提供商")
    parser.add_argument("--webhook", help="Webhook URL")
    parser.add_argument("--platform", choices=["dingtalk", "feishu"], help="机器人平台")
    args = parser.parse_args()

    print(f"[*] 正在采集系统安全数据...")
    snapshot = get_system_snapshot()
    
    print(f"[*] 正在使用 {args.provider} 进行深度分析...")
    report = analyze_snapshot(snapshot, args.provider)
    
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)
    
    print(f"[+] 安全审计报告已生成: {args.output}")
    
    if args.webhook and args.platform:
        md = format_markdown(report)
        send_webhook(args.webhook, args.platform, md)

if __name__ == "__main__":
    main()