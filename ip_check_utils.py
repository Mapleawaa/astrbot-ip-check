import aiohttp
import asyncio
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger("astrbot")

class IPCheckClient:
    def __init__(self):
        self.session = aiohttp.ClientSession(headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        })

    async def close(self):
        if self.session:
            await self.session.close()

    async def _fetch(self, url: str, retries: int = 2) -> Dict[str, Any]:
        """通用请求函数，支持重试"""
        for i in range(retries + 1):
            try:
                async with self.session.get(url, timeout=15) as response:
                    if response.status == 200:
                        return await response.json()
                    else:
                        logger.warning(f"Request to {url} failed with status {response.status}")
            except asyncio.TimeoutError:
                logger.warning(f"Request to {url} timed out (attempt {i+1}/{retries+1})")
            except Exception as e:
                logger.error(f"Request to {url} error: {e}")
            
            if i < retries:
                await asyncio.sleep(1) # 重试间隔
        return {}

    async def get_ip_info_ipapi(self, ip: str) -> Dict[str, Any]:
        """从 api.ipapi.is 获取 IP 信息"""
        url = f"https://api.ipapi.is/?q={ip}"
        return await self._fetch(url)

    async def get_ip_info_maxmind(self, ip: str, lang: str = "cn") -> Dict[str, Any]:
        """从 ipinfo.check.place 获取 Maxmind 数据 (ip.sh 使用的源)"""
        url = f"https://ipinfo.check.place/{ip}?lang={lang}"
        return await self._fetch(url)
    
    async def get_ip_info_scamalytics(self, ip: str) -> Dict[str, Any]:
        """从 ipinfo.check.place 获取 Scamalytics 数据"""
        url = f"https://ipinfo.check.place/{ip}?db=scamalytics"
        return await self._fetch(url)

    async def get_ip_info_abuseipdb(self, ip: str) -> Dict[str, Any]:
        """从 ipinfo.check.place 获取 AbuseIPDB 数据"""
        url = f"https://ipinfo.check.place/{ip}?db=abuseipdb"
        return await self._fetch(url)
        
    async def get_ip_info_ipqs(self, ip: str) -> Dict[str, Any]:
        """从 ipinfo.check.place 获取 IPQS 数据"""
        url = f"https://ipinfo.check.place/{ip}?db=ipqualityscore"
        return await self._fetch(url)

    async def check_ip(self, ip: str) -> Dict[str, Any]:
        """综合检测 IP 信息"""
        results = {}
        
        # 并发请求
        tasks = [
            self.get_ip_info_maxmind(ip),
            self.get_ip_info_ipapi(ip),
            self.get_ip_info_scamalytics(ip),
            self.get_ip_info_abuseipdb(ip),
            self.get_ip_info_ipqs(ip)
        ]
        
        maxmind, ipapi, scamalytics, abuseipdb, ipqs = await asyncio.gather(*tasks)
        
        results['maxmind'] = maxmind
        results['ipapi'] = ipapi
        results['scamalytics'] = scamalytics
        results['abuseipdb'] = abuseipdb
        results['ipqs'] = ipqs
        
        return results
