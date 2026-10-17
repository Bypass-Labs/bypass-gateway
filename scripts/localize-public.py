#!/usr/bin/env python3
"""Generate ES/AR public pages from reviewed text catalogs; no runtime translation."""
from html.parser import HTMLParser
from html import escape, unescape
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import argparse, json, re

PAGES = ('index', 'platform', 'security', 'productivity', 'cost-savings', 'contact', 'docs')
ROUTES = {'/', '/platform', '/security', '/productivity', '/cost-savings', '/contact', '/docs', '/get-started', '/login', '/onboarding', '/join', '/app', '/demo', '/workspace'}
ATTRS = {'title', 'alt', 'aria-label', 'placeholder', 'data-notify'}
VOID = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'}

def key(text):
    return re.sub(r'\s+', ' ', text).strip()

def local_url(value, locale):
    u = urlsplit(value)
    if u.scheme or u.netloc or not u.path.startswith('/') or u.path not in ROUTES:
        return value
    path = '/' + locale + ('/' if u.path == '/' else u.path)
    return urlunsplit(('', '', path, u.query, u.fragment))

class Page(HTMLParser):
    def __init__(self, locale=None, catalog=None):
        super().__init__(convert_charrefs=True)
        self.locale, self.catalog = locale, catalog
        self.parts, self.stack, self.units = [], [], set()
    def translate(self, text):
        unit = key(text)
        if not unit or not re.search('[A-Za-z]', unit):
            return text
        self.units.add(unit)
        if self.locale is None:
            return text
        if self.catalog is None: return text
        value = self.catalog[unit][self.locale]
        if not value:
            raise ValueError('Missing translation: ' + unit)
        return text[:len(text)-len(text.lstrip())] + value + text[len(text.rstrip()):]
    def handle_starttag(self, tag, attrs):
        raw = self.get_starttag_text()
        values = dict(attrs)
        if tag == 'html' and self.locale:
            raw = re.sub(r'\blang="[^"]*"', 'lang="'+self.locale+'"', raw)
            raw = raw[:-1] + ' dir="' + ('rtl' if self.locale == 'ar' else 'ltr') + '">'
        def attr(match):
            name, sep, quote, value = match.groups()
            decoded = unescape(value)
            if name in ATTRS or (tag=='meta' and name=='content' and (values.get('name') in {'description','twitter:title','twitter:description'} or values.get('property') in {'og:title','og:description'})):
                decoded = self.translate(decoded)
            if self.locale and name == 'href' and tag == 'a':
                decoded = local_url(decoded, self.locale)
            return name + sep + quote + escape(decoded, quote=True) + quote
        raw = re.sub(r'([\w:-]+)(\s*=\s*)([\'"])(.*?)\3', attr, raw)
        if self.locale == 'ar' and tag in {'pre','code'} and 'dir=' not in raw:
            raw = raw[:-1]+' dir="ltr">'
        self.parts.append(raw)
        if tag not in VOID: self.stack.append(tag)
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if self.stack and self.stack[-1] == tag: self.stack.pop()
        if self.parts[-1].endswith('>') and not self.parts[-1].endswith('/>'): self.parts[-1] = self.parts[-1][:-1]+'/>'
    def handle_endtag(self, tag):
        self.parts.append('</'+tag+'>')
        if tag in self.stack:
            self.stack = self.stack[:len(self.stack)-1-self.stack[::-1].index(tag)]
    def handle_data(self, data):
        if any(t in self.stack for t in ('script','style','pre','code')):
            self.parts.append(data)
        else:
            self.parts.append(escape(self.translate(data), quote=False))
    def handle_comment(self, data): self.parts.append('<!--'+data+'-->')
    def handle_decl(self, decl): self.parts.append('<!'+decl+'>')

def source(path):
    text = path.read_text()
    return re.sub(r'<div\b[^>]*class="lang-toggle"[^>]*>.*?</div>', '', text, flags=re.S)

def metadata(text, page, locale):
    origin = 'https://gateway.bypasslabs.ai'
    route = '/' if page == 'index' else '/' + page
    def address(language):
        return origin + (route if language == 'en' else '/' + language + route)
    text = re.sub(r'<link\b[^>]*rel="(?:canonical|alternate)"[^>]*>\s*', '', text)
    links = '<link rel="canonical" href="'+address(locale)+'">\n'
    links += ''.join('<link rel="alternate" hreflang="'+language+'" href="'+address(language)+'">\n' for language in ('en','ru','es','ar'))
    links += '<link rel="alternate" hreflang="x-default" href="'+address('en')+'">\n'
    text = text.replace('</head>', links+'</head>')
    text = re.sub(r'(<meta property="og:url" content=")[^"]*', lambda m:m[1]+address(locale), text)
    text = re.sub(r'(<meta property="og:locale" content=")[^"]*', lambda m:m[1]+{'en':'en_US','ru':'ru_RU','es':'es_ES','ar':'ar_AR'}[locale], text)
    return text


def localize_scripts(text, page, locale, catalog, mapping):
    def trace(match):
        data = json.loads(match[1])
        def visit(value, field=''):
            if isinstance(value, dict): return {k:visit(v,k) for k,v in value.items()}
            if isinstance(value, list): return [visit(v) for v in value]
            if isinstance(value, str) and field in {'label','source','request','text'}:
                return catalog[value][locale]
            return value
        return 'window.TRACE_SCENARIOS = '+json.dumps(visit(data),ensure_ascii=False).replace('<','\\u003c')+';'
    text = re.sub(r'window\.TRACE_SCENARIOS\s*=\s*(\[.*?\]);', trace, text, flags=re.S)
    for entry in mapping:
        if entry['file'] != page+'.html' or 'expression' not in entry: continue
        expression = entry['expression']
        if text.count(expression) != 1: raise ValueError('Interactive expression changed: '+expression)
        replacement = json.dumps(catalog[entry['source']][locale],ensure_ascii=False)
        for variable in re.findall(r'\{(\w+)\}',entry['source']):
            if variable not in {'model','tool','topic'}: raise ValueError('Unexpected interactive variable')
            value = '(reqTopic.selectedOptions[0]?.textContent || topic)' if variable == 'topic' else variable
            value = value if locale != 'ar' else "'\\u2068' + "+value+" + '\\u2069'"
            replacement += '.replaceAll('+json.dumps('{'+variable+'}')+', '+value+')'
        text = text.replace(expression, replacement)
    return text


def render(root, catalog, contexts, mapping):
    for name in PAGES:
        original = source(root/(name+'.html'))
        for locale in ('es','ar'):
            text = localize_scripts(original, name, locale, catalog, mapping)
            protected = []
            for override in contexts:
                if override['page'] != name: continue
                fragment = override['source_html']
                if text.count(fragment) != 1: raise ValueError('Context source changed: '+fragment[:100])
                marker = '\ue000'+str(len(protected))+'\ue001'
                replacement = Page(locale, None)
                replacement.feed(override[locale+'_html'])
                protected.append((marker,''.join(replacement.parts)))
                text = text.replace(fragment,marker)
            parser = Page(locale,catalog)
            parser.feed(text)
            result = ''.join(parser.parts)
            for marker,fragment in protected: result = result.replace(marker,fragment)
            result = metadata(result,name,locale)
            (root/locale).mkdir(exist_ok=True)
            (root/locale/(name+'.html')).write_text(result)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[1]/'cmd/aifw-demo/webdemo')
    ap.add_argument('--catalog',type=Path)
    ap.add_argument('--extract',action='store_true')
    args=ap.parse_args()
    catalog_path=args.catalog or args.root/'locales/public.json'
    if args.extract:
        units={}
        for name in PAGES:
            parser=Page();parser.feed(source(args.root/(name+'.html')))
            for unit in sorted(parser.units):units.setdefault(unit,{'es':'','ar':''})
        catalog_path.write_text(json.dumps(units,ensure_ascii=False,indent=2)+'\n')
        print(len(units));return
    catalog=json.loads(catalog_path.read_text())
    contexts=json.loads((args.root/'locales/public-context.json').read_text())
    mapping=json.loads((args.root/'locales/public-interactive.json').read_text())
    render(args.root,catalog,contexts,mapping)
    print('Generated 14 public ES/AR pages.')

if __name__=='__main__': main()
