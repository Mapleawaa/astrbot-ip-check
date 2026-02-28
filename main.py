from astrbot.api.event import filter, AstrMessageEvent, MessageEventResult
from astrbot.api.star import Context, Star, register
from astrbot.api import logger
from .ip_check_utils import IPCheckClient
import re
import asyncio

@register("astrbot_ip_check", "IPChecker", "IP 信息与纯净度检测插件", "1.2.0")
class IPCheckPlugin(Star):
    def __init__(self, context: Context):
        super().__init__(context)
        self.queue = asyncio.Queue()
        self.worker_task = None

    async def initialize(self):
        """插件初始化"""
        self.worker_task = asyncio.create_task(self.worker())
        logger.info("IPCheckPlugin worker started.")

    async def terminate(self):
        """插件卸载/停止"""
        if self.worker_task:
            self.worker_task.cancel()
            try:
                await self.worker_task
            except asyncio.CancelledError:
                pass

    async def worker(self):
        """后台处理队列任务"""
        client = IPCheckClient()
        try:
            while True:
                task = await self.queue.get()
                ip = task['ip']
                event: AstrMessageEvent = task['event']
                
                # 构建引用或At消息
                user_name = event.get_sender_name()
                prefix = f"@{user_name} \n" if user_name else ""
                
                try:
                    data = await client.check_ip(ip)
                    report = self.format_report(ip, data)
                    
                    # 优先使用 reply 引用回复
                    # 如果平台不支持，会自动降级为发送新消息（带 @前缀）
                    # 注意：AstrBot 的 event.send() 默认行为可能因适配器而异
                    # 这里显式构建一个 MessageChain 进行回复可能更稳妥，但为了兼容性，
                    # 我们先尝试使用 event.reply() 如果存在，或者直接 send(prefix + msg)
                    
                    # 在 AstrBot 中，event 本身通常没有 reply 方法，而是通过 yield 返回 MessageEventResult
                    # 或者使用 event.send()。
                    # 如果是在 worker 中异步处理，我们只能用 event.send()
                    
                    # 为了更好的群聊体验，我们加上 @用户
                    await event.send(prefix + report)
                    
                except Exception as e:
                    logger.error(f"Worker process task failed: {e}")
                    await event.send(f"{prefix}❌ IP {ip} 检测失败: {str(e)}")
                finally:
                    self.queue.task_done()
                    # 适当间隔，避免过于频繁请求 API
                    await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            await client.close()

    @filter.command("ipcheck")
    async def ipcheck(self, event: AstrMessageEvent, ip: str = None):
        """IP 信息检测
        用法: /ipcheck <IP>
        """
        user_name = event.get_sender_name()
        prefix = f"@{user_name} " if user_name else ""

        if not ip:
            yield event.plain_result(f"{prefix}请输入要检测的 IP 地址。用法: /ipcheck <IP>")
            return

        # 简单的 IP 格式校验
        if not re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", ip) and not re.match(r"^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$", ip):
             pass # 暂不强制拦截，交给 API 验证

        q_size = self.queue.qsize()
        await self.queue.put({'ip': ip, 'event': event})
        
        if q_size > 0:
            yield event.plain_result(f"{prefix}🔍 已加入检测队列，当前排队任务: {q_size}，请稍候...")
        else:
            yield event.plain_result(f"{prefix}🔍 正在检测 IP: {ip}，请稍候...")

    def format_report(self, ip: str, data: dict) -> str:
        maxmind = data.get('maxmind', {})
        ipapi = data.get('ipapi', {})
        scamalytics = data.get('scamalytics', {})
        abuseipdb = data.get('abuseipdb', {})
        ipqs = data.get('ipqs', {})
        
        # 基础信息 (Maxmind)
        asn = maxmind.get('ASN', {}).get('AutonomousSystemNumber', 'N/A')
        org = maxmind.get('ASN', {}).get('AutonomousSystemOrganization', 'N/A')
        country = maxmind.get('Country', {}).get('Name', 'N/A')
        city = maxmind.get('City', {}).get('Name', 'N/A')
        region = maxmind.get('City', {}).get('Subdivisions', [{'Name': ''}])[0].get('Name', '')
        
        # 风险评分
        scam_score = scamalytics.get('scamalytics', {}).get('scamalytics_score', 'N/A')
        abuse_score = abuseipdb.get('data', {}).get('abuseConfidenceScore', 'N/A')
        ipqs_score = ipqs.get('fraud_score', 'N/A')
        
        # 风险因子 (从 ipapi 获取)
        is_proxy = "是" if ipapi.get('is_proxy') else "否"
        is_vpn = "是" if ipapi.get('is_vpn') else "否"
        is_tor = "是" if ipapi.get('is_tor') else "否"
        is_dc = "是" if ipapi.get('is_datacenter') else "否"
        
        # 错误检查
        error_tips = []
        if not maxmind and not ipapi:
             error_tips.append("⚠️ 基础信息获取失败")
        if not scamalytics and not abuseipdb and not ipqs:
             error_tips.append("⚠️ 风险评分获取失败")

        report = [
            f"🌍 **IP 检测报告**: `{ip}`",
            f"━━━━━━━━━━━━━━━━",
            f"**[基础信息]**",
            f"🏳️ 地区: {country} {region} {city}",
            f"🏢 ASN: AS{asn} {org}",
            f"",
            f"**[风险评分]**",
            f"🛡️ Scamalytics: {scam_score}/100",
            f"🛡️ AbuseIPDB: {abuse_score}/100",
            f"🛡️ IPQS: {ipqs_score}/100",
            f"",
            f"**[类型检测]**",
            f"Proxy: {is_proxy} | VPN: {is_vpn}",
            f"Tor: {is_tor} | DataCenter: {is_dc}",
            f"━━━━━━━━━━━━━━━━",
            f"数据来源: Maxmind, IPapi, Scamalytics, AbuseIPDB, IPQS"
        ]
        
        if error_tips:
            report.append("\n" + "\n".join(error_tips))
        
        return "\n".join(report)
