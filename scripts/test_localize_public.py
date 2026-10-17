import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('localize_public', Path(__file__).with_name('localize-public.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class PublicLocalizationTest(unittest.TestCase):
    def test_preserves_policy_data_and_rewrites_only_public_links(self):
        page = module.Page('ar', {'Rules': {'ar':'القواعد'}})
        page.feed('<html lang="en"><a href="/docs?x=1#policy">Rules</a><a href="/downloads/client.msi"><code>models_allow</code></a><pre>{"mode":"block"}</pre><script>const tool="wire.process";</script></html>')
        text = ''.join(page.parts)
        self.assertIn('dir="rtl"', text)
        self.assertIn('/ar/docs?x=1#policy', text)
        self.assertIn('/downloads/client.msi', text)
        self.assertIn('<code dir="ltr">models_allow</code>', text)
        self.assertIn('{"mode":"block"}', text)
        self.assertIn('const tool="wire.process"', text)

    def test_missing_translation_is_an_error(self):
        with self.assertRaises((KeyError, ValueError)):
            module.Page('es', {}).feed('<p>Required explanation</p>')

    def test_localized_script_changes_copy_without_changing_verdicts(self):
        source='<script>window.TRACE_SCENARIOS = [{"label":"Safe request","verdict":{"kind":"allowed","text":"Allowed"}}];</script>'
        result=module.localize_scripts(source,'index','es',{'Safe request':{'es':'Solicitud segura'},'Allowed':{'es':'Permitida'}},[])
        self.assertIn('Solicitud segura',result)
        self.assertIn('"kind": "allowed"',result)
        self.assertIn('Permitida',result)

    def test_generated_metadata_has_all_locales_and_english_default(self):
        result=module.metadata('<html><head><link rel="canonical" href="https://gateway.bypasslabs.ai/docs"></head></html>','docs','ar')
        for language in ('en','ru','es','ar','x-default'):
            self.assertIn('hreflang="'+language+'"',result)
        self.assertIn('rel="canonical" href="https://gateway.bypasslabs.ai/ar/docs"',result)
        self.assertIn('hreflang="x-default" href="https://gateway.bypasslabs.ai/docs"',result)

if __name__=='__main__':unittest.main()
