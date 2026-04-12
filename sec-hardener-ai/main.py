import os
import json
import argparse
# 延迟导入 requests
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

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

    # 本地降级分析逻辑
    risks = []
    recommendations = []

    ssh_cfg = data.get("ssh_config", "")
    ports = data.get("open_ports", "")
    auth_log = data.get("auth_log", "")
    log_lower = auth_log.lower()

    # 1. SSH 配置检查
    if "permitrootlogin yes" in ssh_cfg.lower():
        risks.append("SSH 风险：允许 root 用户直接登录")
        recommendations.append("将 /etc/ssh/sshd_config 中的 PermitRootLogin 设置为 no")
    if "passwordauthentication yes" in ssh_cfg.lower() or "#passwordauthentication" in ssh_cfg.lower():
        risks.append("SSH 风险：允许密码认证，存在暴力破解风险")
        recommendations.append("建议禁用密码认证：PasswordAuthentication no，并改用 SSH 密钥")

    # 2. 端口检查 (SSH, Telnet, FTP)
    dangerous_ports = {"21": "FTP", "23": "Telnet", "22": "SSH(请确认是否已加固)"}
    for p, name in dangerous_ports.items():
        if f":{p} " in ports:
            risks.append(f"端口风险：发现服务端口 {p} ({name}) 开放")
            recommendations.append(f"确保 {name} 服务已配置安全访问限制")

    # 3. 日志分析 (暴力破解, 提权, 非法尝试)
    import re
    
    # 提取失败登录信息 (用户名 + IP)
    failed_attempts = re.findall(r"failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)", log_lower)
    accepted_attempts = re.findall(r"accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)", log_lower)
    
    if failed_attempts:
        unique_failed = list(set(failed_attempts))
        details = [f"{user} (IP: {ip})" for user, ip in unique_failed]
        risks.append(f"登录异常：检测到 {len(failed_attempts)} 次失败登录尝试，涉及用户/IP: {', '.join(details)}")
        recommendations.append("检查是否有暴力破解攻击，建议在防火墙封禁高频攻击 IP")
    
    if accepted_attempts:
        unique_accepted = list(set(accepted_attempts))
        details = [f"{user} (IP: {ip})" for user, ip in unique_accepted]
        risks.append(f"审计：以下用户近期有成功登录记录: {', '.join(details)}")
        recommendations.append("请核实上述登录来源 IP 是否为可信设备")
    
    if "sudo" in log_lower:
        risks.append("权限审计：发现 sudo 提权或相关行为记录")
        recommendations.append("检查 sudo 日志记录的命令是否合法")
            
    return {
        "risks": risks if risks else ["未检测到严重风险"],
        "recommendations": recommendations if recommendations else ["已通过基础审计，建议定期检查"],
        "severity_level": "中" if risks else "低",
        "summary": "本地全面审计完成 (包含用户名与来源IP追踪)"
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
    if not HAS_REQUESTS:
        print("[-] 无法发送告警：未安装 requests 库，请执行 pip install requests")
        return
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