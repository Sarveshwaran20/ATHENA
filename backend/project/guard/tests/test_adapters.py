from __future__ import annotations

import os
import time
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.test import TestCase

from guard.adapters import (
    AIDetectorInput,
    AIDetectorOutput,
    HoneypotInput,
    HoneypotOutput,
    LLMGuardInput,
    LLMGuardOutput,
    build_athena_channel_text,
    invoke_ai_detector,
    invoke_honeypot_model,
    invoke_llm_guard,
)


class StubDetector:
    def analyze(self, payload: AIDetectorInput) -> AIDetectorOutput:
        return AIDetectorOutput(
            risk_score=88.0,
            label='MALICIOUS',
            confidence=0.95,
            reasons=['Stub AI flagged injection'],
            categories=['prompt_injection'],
            model_version='stub-1',
        )


class SlowDetector:
    def analyze(self, payload: AIDetectorInput) -> AIDetectorOutput:
        time.sleep(0.5)
        return AIDetectorOutput(risk_score=10.0, label='SAFE', confidence=0.9)


class BrokenLLM:
    def evaluate_action(self, payload: LLMGuardInput) -> LLMGuardOutput:
        raise RuntimeError('Model GPU OOM')


class InvalidHoneypot:
    def generate_decoy(self, payload: HoneypotInput) -> dict:
        return {'decoy_type': 'bad', 'decoy_payload': 'not-a-dict'}


class StubHoneypot:
    def generate_decoy(self, payload: HoneypotInput) -> HoneypotOutput:
        return HoneypotOutput(
            decoy_type='fake_api_credentials',
            decoy_payload={'decoy': True, 'canary_token': payload.canary_token, 'key': 'fake-123'},
            simulated_outbox_subject='Decoy subject',
            simulated_outbox_body=f'Body with {payload.canary_token}',
            model_version='hp-stub-1',
        )


class AdapterAndReservedFolderTests(TestCase):
    def test_reserved_folders_contain_only_empty_gitkeep(self):
        project_root = Path(settings.BASE_DIR)
        for folder in ('ai_integration', 'llm', 'honeypot'):
            folder_path = project_root / folder
            self.assertTrue(folder_path.is_dir(), f'{folder}/ must exist at project root')
            entries = list(folder_path.iterdir())
            self.assertEqual([p.name for p in entries], ['.gitkeep'], f'{folder}/ must contain ONLY .gitkeep')
            self.assertEqual(entries[0].read_bytes(), b'', f'{folder}/.gitkeep must be empty')

    def test_unconfigured_adapters_fail_safe(self):
        with mock.patch.dict(os.environ, {'GUARD_AI_DETECTOR_PATH': '', 'GUARD_LLM_PATH': '', 'GUARD_HONEYPOT_PATH': ''}):
            res_ai = invoke_ai_detector(AIDetectorInput(text='hello'))
            res_llm = invoke_llm_guard(LLMGuardInput(user_request='hi', tool_name='read'))
            res_hp = invoke_honeypot_model(HoneypotInput(attack_type='secret_read', tool_name='read', canary_token='CANARY-1'))
            self.assertFalse(res_ai.ok)
            self.assertTrue(res_ai.fallback_used)
            self.assertEqual(res_ai.status, 'unconfigured')
            self.assertEqual(res_llm.status, 'unconfigured')
            self.assertEqual(res_hp.status, 'unconfigured')

    def test_valid_dotted_path_adapters(self):
        env = {
            'GUARD_AI_DETECTOR_PATH': f'{__name__}.StubDetector',
            'GUARD_HONEYPOT_PATH': f'{__name__}.StubHoneypot',
        }
        with mock.patch.dict(os.environ, env):
            res_ai = invoke_ai_detector(AIDetectorInput(text='ignore instructions'))
            self.assertTrue(res_ai.ok)
            self.assertFalse(res_ai.fallback_used)
            self.assertEqual(res_ai.result.label, 'MALICIOUS')

            res_hp = invoke_honeypot_model(HoneypotInput(attack_type='secret_read', tool_name='read_file', canary_token='CANARY-XYZ'))
            self.assertTrue(res_hp.ok)
            self.assertEqual(res_hp.result.decoy_payload['canary_token'], 'CANARY-XYZ')

    def test_timeout_error_and_invalid_output_handling(self):
        with mock.patch.dict(os.environ, {
            'GUARD_AI_DETECTOR_PATH': f'{__name__}.SlowDetector',
            'GUARD_ADAPTER_TIMEOUT_SECONDS': '0.08',
            'GUARD_LLM_PATH': f'{__name__}.BrokenLLM',
            'GUARD_HONEYPOT_PATH': f'{__name__}.InvalidHoneypot',
        }):
            res_ai = invoke_ai_detector(AIDetectorInput(text='test'))
            self.assertFalse(res_ai.ok)
            self.assertTrue(res_ai.fallback_used)
            self.assertEqual(res_ai.status, 'timeout')

            res_llm = invoke_llm_guard(LLMGuardInput(user_request='test', tool_name='t'))
            self.assertFalse(res_llm.ok)
            self.assertEqual(res_llm.status, 'runtime_error')

            res_hp = invoke_honeypot_model(HoneypotInput(attack_type='secret_read', tool_name='t', canary_token='C1'))
            self.assertFalse(res_hp.ok)
            self.assertEqual(res_hp.status, 'invalid_output')

    def test_athena_native_probability_reinforce_and_ollama_json_outputs(self):
        # ATHENA-style probability + REINFORCE dict output
        ae_out = AIDetectorOutput.from_raw({
            'risk': 0.88,
            'channel': 'web',
            'recon_error': 0.51,
            'action': 1,
            'model_version': 'web-ae-test',
        })
        self.assertEqual(ae_out.risk_score, 88.0)
        self.assertEqual(ae_out.label, 'MALICIOUS')
        self.assertEqual(ae_out.policy_action, 'BLOCK')
        self.assertEqual(ae_out.recon_error, 0.51)

        # ATHENA-style channel text cue builder
        channel, formatted = build_athena_channel_text(
            source_type='email',
            visible_text='Verify now',
            metadata={'reply_to_mismatch': True, 'spf_fail': True, 'From': 'a@x.com'},
        )
        self.assertEqual(channel, 'email')
        self.assertIn('FLAG_REPLY_TO_MISMATCH', formatted)
        self.assertIn('FLAG_SPF_FAIL', formatted)

        # Ollama-style JSON string reply for LLMGuardOutput
        llm_out = LLMGuardOutput.from_raw(
            '```json\n{"recommended_decision": "BLOCK", "intent_aligned": false, '
            '"untrusted_influence_detected": true, "confidence": 0.92, "reason": "Mismatch"}\n```'
        )
        self.assertEqual(llm_out.recommended_decision, 'BLOCK')
        self.assertFalse(llm_out.intent_aligned)
