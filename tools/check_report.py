from pathlib import Path
import re,json
html=Path('report-preview.html').read_text(encoding='utf-8')
data=json.loads(re.search(r'<script id="report-data" type="application/json">(.*?)</script>',html,re.S).group(1))
assert len(data['findings'])==4
assert data['findings'][-1]['message'].startswith('Literal test:')
assert '</script><img src=x' not in html
assert '@@DATA@@' not in html and '@@FONT@@' not in html
js=re.findall(r'<script>(.*?)</script>',html,re.S)[0]
Path('build/report-script-check.js').write_text(js,encoding='utf-8')
print('Report payload, injection escaping and embedded resources: PASS')
