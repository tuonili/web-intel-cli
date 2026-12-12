"""HTML extraction (title, meta, scripts, links) plus social links and public emails."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import unquote, urljoin, urlsplit

MAX_PARSE_CHARS = 1_500_000
MAX_LINKS = 5000
MAX_SOCIAL_PER_NETWORK = 5
MAX_AT_SIGNS = 3000


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: List[str] = []
        self._in_title = False
        self._title_done = False
        self.meta: Dict[str, List[str]] = {}
        self.assets: List[str] = []
        self.links: List[str] = []
        self.mailtos: List[str] = []
        self.canonical: Optional[str] = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or '') for k, v in attrs if k}
        if tag == 'title' and not self._title_done:
            self._in_title = True
        elif tag == 'meta':
            key = (a.get('name') or a.get('property') or a.get('http-equiv') or '').strip().lower()
            if key and 'content' in a:
                self.meta.setdefault(key, []).append(a['content'].strip())
        elif tag == 'script' and a.get('src'):
            self.assets.append(a['src'].strip())
        elif tag == 'link' and a.get('href'):
            href = a['href'].strip()
            self.assets.append(href)
            if self.canonical is None and 'canonical' in a.get('rel', '').lower().split():
                self.canonical = href
        elif tag == 'a' and a.get('href') and len(self.links) < MAX_LINKS:
            href = a['href'].strip()
            if href.lower().startswith('mailto:'):
                self.mailtos.append(href)
            else:
                self.links.append(href)

    def handle_endtag(self, tag):
        if tag == 'title' and self._in_title:
            self._in_title = False
            self._title_done = True

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)


def _absolute(base_url: str, url: str) -> str:
    try:
        return urljoin(base_url, url) if base_url else url
    except ValueError:
        return url


def parse_page(html: str, base_url: str = '') -> dict:
    """Parse HTML into the signals used by fingerprinting and contact extraction."""
    parser = _PageParser()
    try:
        parser.feed((html or '')[:MAX_PARSE_CHARS])
        parser.close()
    except Exception:  # extremely malformed markup: keep what was parsed
        pass
    meta = parser.meta
    title = re.sub(r'\s+', ' ', ''.join(parser.title_parts)).strip()[:300]
    description = next((d for key in ('description', 'og:description', 'twitter:description')
                        for d in meta.get(key, ()) if d), '')
    return {
        'title': title or None,
        'description': re.sub(r'\s+', ' ', description).strip()[:1000] or None,
        'canonicalUrl': _absolute(base_url, parser.canonical) if parser.canonical else None,
        'meta': meta,
        'scripts': [_absolute(base_url, s) for s in parser.assets],
        'links': [_absolute(base_url, link) for link in parser.links],
        'mailtos': parser.mailtos,
    }


# ------------------------------------------------------------------ social
GH_RESERVED = {'features', 'pricing', 'about', 'login', 'join', 'signup', 'sponsors', 'topics',
               'marketplace', 'enterprise', 'site', 'security', 'contact', 'orgs', 'apps',
               'settings', 'explore', 'collections', 'trending', 'customer-stories', 'readme',
               'team', 'solutions', 'resources', 'events', 'search', 'notifications', 'new'}
X_RESERVED = {'intent', 'share', 'home', 'hashtag', 'search', 'i', 'explore', 'login', 'signup',
              'settings', 'privacy', 'tos', 'messages', 'notifications'}
FB_RESERVED = {'sharer', 'sharer.php', 'share.php', 'dialog', 'tr', 'plugins', 'login',
               'login.php', 'help', 'policies', 'privacy'}
IG_RESERVED = {'p', 'reel', 'reels', 'explore', 'accounts', 'stories', 'tv', 'direct'}


def _classify_social(url: str):
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ('http', 'https'):
        return None
    host = (parts.hostname or '').lower()
    host = host[4:] if host.startswith('www.') else host
    segs = [s for s in parts.path.split('/') if s]
    if not segs:
        return None
    first = segs[0].lower()
    if host == 'github.com' and first not in GH_RESERVED:
        return 'github', 'https://github.com/' + '/'.join(segs[:2])
    if host.endswith('linkedin.com') and first in ('company', 'in', 'school', 'showcase') and len(segs) > 1:
        return 'linkedin', f'https://www.linkedin.com/{first}/{segs[1]}'
    if host in ('twitter.com', 'x.com', 'mobile.twitter.com') and first not in X_RESERVED:
        return 'x', f'https://x.com/{segs[0]}'
    if host in ('youtube.com', 'm.youtube.com'):
        if first.startswith('@'):
            return 'youtube', f'https://www.youtube.com/{segs[0]}'
        if first in ('c', 'channel', 'user') and len(segs) > 1:
            return 'youtube', f'https://www.youtube.com/{first}/{segs[1]}'
        return None
    if host in ('facebook.com', 'm.facebook.com', 'fb.com') and first not in FB_RESERVED:
        return 'facebook', f'https://www.facebook.com/{segs[0]}'
    if host == 'instagram.com' and first not in IG_RESERVED:
        return 'instagram', f'https://www.instagram.com/{segs[0]}'
    if host == 'tiktok.com' and first.startswith('@'):
        return 'tiktok', f'https://www.tiktok.com/{segs[0]}'
    if host == 'discord.gg':
        return 'discord', f'https://discord.gg/{segs[0]}'
    if host == 'discord.com' and first == 'invite' and len(segs) > 1:
        return 'discord', f'https://discord.gg/{segs[1]}'
    return None


def extract_social_links(links: List[str]) -> Dict[str, List[str]]:
    """Group public profile links by network (deduped, capped per network)."""
    out: Dict[str, List[str]] = {}
    seen = set()
    for link in links or ():
        hit = _classify_social(link)
        if not hit:
            continue
        network, url = hit
        key = url.lower().rstrip('/')
        if key in seen or len(out.get(network, ())) >= MAX_SOCIAL_PER_NETWORK:
            continue
        seen.add(key)
        out.setdefault(network, []).append(url)
    return out


# ------------------------------------------------------------------ emails
_LOCAL_TAIL = re.compile(r'[A-Za-z0-9._%+-]{1,64}$')
_DOMAIN_HEAD = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                          r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*'
                          r'\.[A-Za-z]{2,24}(?![A-Za-z0-9-])')
_FULL_EMAIL = re.compile(r'^[a-z0-9._%+-]{1,64}@[a-z0-9.-]+\.[a-z]{2,24}$')
BAD_TLDS = {'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'avif', 'ico', 'js', 'mjs', 'css', 'json',
            'woff', 'woff2', 'ttf', 'map', 'mp4', 'webm', 'php', 'html'}
BLOCKED_DOMAINS = ('example.com', 'example.org', 'example.net', 'domain.com', 'email.com',
                   'yourdomain.com', 'yourcompany.com', 'company.com', 'test.com', 'mysite.com',
                   'sentry.io', 'wixpress.com', 'sentry-next.wixpress.com')


def _clean_email(candidate: str) -> Optional[str]:
    email = unquote(candidate).strip().strip('.').lower()
    local, _, domain = email.partition('@')
    local = re.sub(r'^(?:u00[0-9a-f]{2})+', '', local).lstrip('.')
    email = f'{local}@{domain}'
    if not local or '..' in email or not _FULL_EMAIL.match(email):
        return None
    if domain.rsplit('.', 1)[-1] in BAD_TLDS or re.fullmatch(r'[0-9a-f]{16,}', local):
        return None
    if any(domain == d or domain.endswith('.' + d) for d in BLOCKED_DOMAINS):
        return None
    return email


def extract_emails(html: str, mailtos: Optional[List[str]] = None, limit: int = 20) -> List[str]:
    """Public emails from ``mailto:`` links first, then from the raw HTML."""
    found: List[str] = []

    def add(candidate: str) -> None:
        email = _clean_email(candidate)
        if email and email not in found and len(found) < limit:
            found.append(email)

    for href in mailtos or ():
        for addr in href[7:].split('?', 1)[0].split(','):
            add(addr)
    text = (html or '')[:MAX_PARSE_CHARS]
    pos, seen_at = text.find('@'), 0
    while pos != -1 and seen_at < MAX_AT_SIGNS and len(found) < limit:
        seen_at += 1
        local = _LOCAL_TAIL.search(text[max(0, pos - 64):pos])
        domain = _DOMAIN_HEAD.match(text, pos + 1)
        if local and domain:
            add(f'{local.group(0)}@{domain.group(0)}')
        pos = text.find('@', pos + 1)
    return found
