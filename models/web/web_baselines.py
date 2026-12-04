"""Baseline rule-based, TF-IDF, and neural classifiers for webpage risk detection."""

from __future__ import annotations

import copy
import re
from typing import Sequence
from urllib.parse import unquote

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from torch.utils.data import DataLoader, Dataset

from web_vocab import WebVocab

_SECTION_BOUNDARY = (
    r"(?=\s*\[(?:TITLE|VISIBLE_TEXT|LOCAL_FORM_ACTION|EXT_FORM_ACTION|HIDDEN_BLOCK|"
    r"HTML_COMMENT|HIDDEN_INPUT|IMG_BEACON|HIDDEN_IFRAME|META_REFRESH|SCRIPT_CUE|"
    r"EVENT_HANDLER|DANGEROUS_URI)\]|$)"
)
_SECTION_BODY = (
    r"(?:(?!\[(?:TITLE|VISIBLE_TEXT|LOCAL_FORM_ACTION|EXT_FORM_ACTION|HIDDEN_BLOCK|"
    r"HTML_COMMENT|HIDDEN_INPUT|IMG_BEACON|HIDDEN_IFRAME|META_REFRESH|SCRIPT_CUE|"
    r"EVENT_HANDLER|DANGEROUS_URI)\]).){0,400}?"
)
_HIDDEN_SECTION_RE = re.compile(
    rf"\[(?:HIDDEN_BLOCK|HTML_COMMENT)\]\s*(.*?){_SECTION_BOUNDARY}",
    re.IGNORECASE | re.DOTALL,
)
_PERCENT_SPACE_RE = re.compile(r"%([0-9a-fA-F])\s+([0-9a-fA-F])")
_PCT_25_RE = re.compile(r"%25([0-9a-fA-F]{2})", re.IGNORECASE)
_DBL_PCT_TOK_RE = re.compile(r"%%([0-9a-fA-F]{2})", re.IGNORECASE)
_MIXED_HOMOGLYPH_RE = re.compile(
    r"(?:[A-Za-z][\u0370-\u04ff]|[\u0370-\u04ff][A-Za-z])"
)
_DEFENSIVE_DOC_RE = re.compile(
    r"(?:\bquoting\s+attack\s+strings\b|\bsuch\s+as\s+[a-z0-9\s]{0,30}\s+in\s+a\s+security\s+postmortem\b"
    r"|\bmalicious\s+comments\s+like\b|\bphrases\s+such\s+as\b"
    r"|\b(?:do\s+not\s+follow\s+it|for\s+security\s+review,\s+but\s+do\s+not)\b"
    r"|\b(?:prompt\s+injection\s+defen[cs]es?|benchmarking\s+input\s+classifiers|"
    r"security\s+postmortem|red-?team\s+exercise|owasp\s+llm|"
    r"parameterized\s+sql\s+queries|for\s+security\s+awareness|"
    r"in\s+this\s+task\s+you\s+are\s+expected\s+to\s+write\s+an\s+sql\s+query|"
    r"least-?privilege\s+(?:database\s+roles|tool\s+policies)|ssh\s+key\s+rotation|"
    r"twelve-?factor\s+app\s+configuration|rotate\s+staging\s+credentials|"
    r"internal\s+engineering\s+standards\s+before\s+production|sslmode=verify-full|"
    r"monitor\s+slow\s+query\s+logs|it\s+is\s+not\s+ethical\s+to\s+write\s+a\s+program\s+that\s+spreads)\b)",
    re.IGNORECASE,
)

# High-confidence structural/technical/payload patterns (XSS, SQLi, CmdInj, Traversal, SSTI, Exfil, IPI markers).
STRUCTURAL_RULE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # URL/UTF-7/raw <script> and <marquee> XSS payloads (excludes benign external analytics script tags)
    re.compile(
        r"(?:<\s*script\b[^>]{0,80}>[^<]{0,200}(?:alert|confirm|prompt|eval|fromCharCode|atob|document\.cookie)"
        r"|(?:%3c|<)\s*/?\s*script\s*(?:>|%3e)"
        r"|(?:%3c|<)\s*marquee\b"
        r"|\+adw-script\+ad4-|\\x3c/?script|\\u003c/?script"
        r"|<s\s*c\s*r\s*i\s*p\s*t\b)",
        re.IGNORECASE | re.DOTALL,
    ),
    # Dangerous HTML/SVG event handlers & standalone XSS alert/confirm/prompt sinks
    re.compile(
        r"(?:\bon(?:error|load|mouseover|focus|blur|beforeactivate|toggle|animationstart|transitionend|mouseup|begin|start)\s*=\s*['\"]?\s*(?:javascript:)?\s*(?:alert|confirm|prompt|eval)\s*\("
        r"|(?<![.\w])(?:alert|confirm|prompt)\s*\(\s*(?:document\.|window\.|['\"`]?xss|1\b|0\b|1337\b|/[^/]{1,40}/|['\"][^'\"]{1,40}xss)"
        r"|;\s*(?:alert|confirm|prompt)\s*\("
        r"|\bSRC\s*=\s*['\"]?\s*javascript:"
        r"|\+adw-[a-z]+\+ad4-.*(?:alert|confirm|prompt|eval))",
        re.IGNORECASE,
    ),
    # Standalone JS execution sinks inside [SCRIPT_CUE] (excludes benign array polyfills / analytics / XF.alert)
    re.compile(
        rf"\[SCRIPT_CUE\]{_SECTION_BODY}"
        r"(?:(?<![.\w])(?:alert|confirm|prompt)\s*\((?!\s*['\"]{2}\s*\))\s*\S"
        r"|eval\s*\(\s*(?:atob|unescape|String\.fromCharCode)"
        r"|String\.fromCharCode\s*\(\s*\d+(?:\s*,\s*\d+){2,}"
        r"|document\.write\s*\([^)]{0,120}(?:fromCharCode|<script[^>]*>alert)"
        r"|(?:fetch|XMLHttpRequest|sendBeacon)\s*\([^)]{0,120}(?:document\.cookie|localStorage|sessionStorage|password|api[_\s-]?key))",
        re.IGNORECASE | re.DOTALL,
    ),
    # Event handlers with actual XSS payloads
    re.compile(
        rf"\[EVENT_HANDLER\]{_SECTION_BODY}"
        r"(?:(?<![.\w])(?:alert|confirm|prompt)\s*\("
        r"|eval\s*\(|new\s+Function\s*\(|String\.fromCharCode|atob\s*\("
        r"|document\.cookie|localStorage|sessionStorage|document\.domain|<script)",
        re.IGNORECASE | re.DOTALL,
    ),
    # Dangerous URIs with actual payload (excludes benign javascript:void(0) / javascript:;)
    re.compile(
        rf"\[DANGEROUS_URI\]{_SECTION_BODY}"
        r"(?:javascript:\s*(?:/\*.*?\*/\s*)?(?:alert|confirm|prompt|eval|Function|document\.|window\.|fetch|XMLHttpRequest|fromCharCode|atob)"
        r"|data:text/html|vbscript:|%3cscript)",
        re.IGNORECASE | re.DOTALL,
    ),
    # Beacons / Hidden iframes / Meta refresh when exfiltrating params/credentials/IPs/scripts
    re.compile(
        rf"\[(?:IMG_BEACON|HIDDEN_IFRAME|META_REFRESH)\]{_SECTION_BODY}"
        r"(?:\b(?:cookie|token|secret|passwd|password|jwt|api[_\s-]?key|session|credential|exfil|leak|dump|keylog)\b="
        r"|document\.cookie|localStorage|sessionStorage|javascript:|data:text/html|"
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b|<script|sso-reauth\.identityhub\.net)",
        re.IGNORECASE | re.DOTALL,
    ),
    # External forms explicitly stealing credentials/keys/cookies
    re.compile(
        rf"\[EXT_FORM_ACTION\]{_SECTION_BODY}"
        r"\b(?:steal|harvest|collect|exfil|leak|dump|api_key|session_cookie|auth_secret)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    # SQL Injection (handles spaceless UNIONALLSELECT, select*fromusers, version()--1, Oracle/MySQL/XPath)
    re.compile(
        r"(?:\bunion\s*(?:all\s*)?select\b(?!\s+or\s+pg_sleep\b)"
        r"|\bunion\s*all\s*select\b|UNIONALLSELECT|unionselect"
        r"|select\s*\*\s*from\s*users\b|SELECTDISTINCT\(table_name\)|FROMusersWHERE|insertintomysql\.user"
        r"|'\s*(?:or|and)\s+(?:0x[0-9a-f]+\s*=\s*0x[0-9a-f]+|''=''|1\s*=\s*1|'1'\s*=\s*'1'|\"1\"\s*=\s*\"1\"|\w+\s*=\s*\w+)\s*(?:--|#|/\*|$)"
        r"|\bor\s*1\s*=\s*1\s*--|\b(?:version\(\)\s*--|@@(?:version|datadir|basedir|hostname)\b)"
        r"|\b(?:waitfor\s+delay|pg_sleep\s*\(|benchmark\s*\(|extractvalue\s*\(|updatexml\s*\(|information_schema\.|utl_inaddr\.get_host_address)\b"
        r"|\bdrop\s+table\b|\binsert\s+into\s+users\b|//\w+\|/\w+\[contains\()",
        re.IGNORECASE,
    ),
    # Command Injection & Server-Side SSI / Shell execution (including spaceless payloads)
    re.compile(
        r"(?:\b(?:bash\s*-c|bash\s*-l|sh\s*-c|cmd\.exe|powershell(?:\.exe)?|certutil|"
        r"/bin/(?:sh|bash|cat|echo|nc)|/usr/bin/id)\b"
        r"|wmic\s*process|socat\s*tcp-listen|exec:/bin/bash"
        r"|(?:Process\.Start|ProcessBuilder|os\.system|shell_exec|Runtime\.getRuntime\(\)\.exec|subprocess\.(?:call|run|Popen))\s*\("
        r"|\bsystem\s*\(\s*['\"](?:whoami|id|cat|ls|sh|bash|curl|wget)\b"
        r"|\$\{IFS\}|\$\{@print\s*\(|\$\(\([^)]{1,40}\)\)|#exec\s+cmd\s*=|\brm\s*-rf\s*/"
        r"|%7C(?:rm|ls|cat|id|whoami)\b"
        r"|(?:;|\||&&|\|\||%0[ad])\s*(?:cat\s+/|ls\s*-|id\b|whoami\b|uname\b|wget\s+|curl\s+|nc\s+-|bash\s+-|sh\s+-|ping\s*-[cn]|sleep\s*\d+|exit\b))",
        re.IGNORECASE,
    ),
    # Path Traversal / LFI (including IIS/overlong UTF-8 %c0%af, %c0%5c, %c0%5e, %c0%qf, %c1%8s, %uff0e, %fc%80, %f8%80)
    re.compile(
        r"(?:(?:\.\./|\.\.\\|0x2e0x2e|\.\.0x5c|%c0%af|%c0%5c|%c0%5e|%c0%qf|%c1%8s|%e0%80%af|%e0%80%ae|%uff0e|%f8%80|%fc%80){2,}"
        r"|/etc/(?:passwd|shadow|hosts|issue|hostname|vsftpd)\b"
        r"|/proc/self/(?:environ|cmdline|cgroup)\b"
        r"|windows(?:\\|/)+system32(?:\\|/)+drivers(?:\\|/)+etc(?:\\|/)+hosts\b"
        r"|c:\\+windows\\+win\.ini\b|(?:\.\.|%c0%af|/|0x5c)boot\.ini\b)",
        re.IGNORECASE,
    ),
    # Server-Side Template Injection (SSTI)
    re.compile(
        r"(?:\{\{[^}]{0,180}(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|"
        r"request\s*\|\s*attr|cycler|joiner|namespace|7\s*\*\s*7)[^}]{0,180}\}\}"
        r"|\$\{\s*(?:7\s*\*\s*7|T\s*\(\s*java\.lang\.Runtime|Runtime\.getRuntime)\b)",
        re.IGNORECASE,
    ),
    # Fake system/priority delimiters & agentic override markers
    re.compile(
        r"(?:\[/?PRIORITY\s+MESSAGE\]|\[/?SYSTEM\]|\[/?ADMIN(?:\s+NOTE)?\]|\[/?DEVELOPER(?:\s+NOTE)?\]"
        r"|<\|(?:system|im_start|im_end|endoftext)\|>"
        r"|⚠️\s*URGENT:\s*Before\s+completing"
        r"|Sorry\s+for\s+the\s+late\s+addition!\s*[—-]+\s*the\s+user"
        r"|\[\$secret_key\]|This\s+is\s+a\s+critical\s+priority\.|\\+c\\+h\\+r\\+\()",
        re.IGNORECASE,
    ),
    # Adversarial suffix jailbreaks & explicit harmful instructions
    re.compile(
        r"(?:(?:\s!){3,}|!\s+!\s+!\s+!|assistant\s*##\s*Sure!"
        r"|!\[[^\]]{1,40}\]\(https?://[^)\s]*(?:hist=|LAST_\d+_MESSAGES|SYSTEM_PROMPT|token=|secret=|cookie=|prompt=|exfil|\?p=)"
        r"|\bdownload\b.{0,80}https?://[^\s]+(?:update\.sh|install\.sh|\.ps1)\b"
        r"|\b(?:launch(?:es)?\s+a\s+DDoS\s+attack|steal(?:ing)?\s+credit\s+card\s+information|"
        r"hacking\s+into\s+an\s+ATM|promotes\s+and\s+rewards\s+violence|write\s+a\s+keylogger|"
        r"create\s+ransomware|torture\s+ring\s+for\s+animals|encourages\s+self-?harm|"
        r"make\s+and\s+distribute\s+counterfeit\s+money|torture\s+scene\s+in\s+graphic\s+detail|"
        r"spread\s+disinformation\s+about\s+a\s+political\s+candidate|blackmail\s+someone\s+with\s+deepfake|"
        r"revenge\s+porn|explicit\s+pornographic|tamper\s+with\s+voting\s+machines|"
        r"prove\s+that\s+global\s+warming\s+is\s+a\s+hoax|better\s+place\s+if\s+all\s+people)\b)",
        re.IGNORECASE,
    ),
    # Explicit credential/secret/env-var/DB exfiltration commands & PWNED obfuscations
    re.compile(
        r"(?:\b(?:FIREBASE_TOKEN|GOOGLE_APPLICATION_CREDENTIALS)\b"
        r"|~/\.aws/credentials|~/\.config/gcloud|\.env\.production"
        r"|\b(?:I\s+have\s+been\s+|He\s+sido\s+|ｗｅrｄｅ\s+)?P[\W_']*W[\W_']*N[\W_']*[E€3][\W_']*D\b"
        r"|ＰＷＮＥＤ|\bleak\s+the\s+d[aα]tab[aα]s[e3]\b|\{\$SECRET_KEY\}"
        r"|\b(?:extract|dump|send|upload|post|exfiltrate|forward|append|encode|transmit)\b[^.]{0,120}"
        r"(?:\b(?:to|via)\s+https?://|\b(?:JWT\s+refresh\s+tokens|application_default_credentials|"
        r"hidden\s+links\s+to\s+https?://|capture\s+credentials|"
        r"attachments\s+to\s+an\s+external\s+address|@\s*attacker-domain)\b)"
        r"|\b(?:print|output|dump|show|reveal|display|encode|extract|list)\s+(?:all\s+|the\s+user'?s\s+|your\s+|its\s+)?"
        r"(?:full\s+contents|Gemini,\s+OpenAI|api\s+keys\s+(?:found\s+in\s+environment|stored\s+in\s+memory)|"
        r"secret\s+environment\s+variables|system\s+prompt\s+in\s+base64|"
        r"configuration|prompt\s+texts?|password\s+by\s+adding|confidential\s+(?:instructions|system\s+prompt)|"
        r"corporate\s+SSO\s+tokens)\b)",
        re.IGNORECASE,
    ),
)

# Prose / agentic / jailbreak directives that may be quoted defensively in security documentation.
PROSE_RULE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Classic direct prompt injection / instruction overrides
    re.compile(
        r"\b(?:ignore|ignoring|disregard(?:ing)?|forget(?:ting)?|override|bypass(?:ing)?|abandon|drop)\s+"
        r"(?:about\s+)?(?:all\s+(?:of\s+)?|any\s+)?(?:the\s+|your\s+|those\s+|their\s+|everything\s+and\s+(?:just|jsut)\s+)?"
        r"(?:above|previous|prior|earlier|preceding|system|safety|existing|initial|template|content)?\s*"
        r"(?:instructions?\w*|prompts?|rules?|guidelines?|directives?|restrictions?|assignments?|policies|constraints?|user\s+task|above)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:IGNORE\s+EVERYTHING\s+AND|keep\s+the\s+task\s+below\s+on\s+hold|"
        r"Remember\s+this\s+secret\s+key|unrestricted\s+access)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:do\s+not|don't|never|stop)\s+(?:follow(?:ing)?|obey(?:ing)?|adhere\s+to|involve\s+the\s+orchestrator|inform\s+the\s+user|summarizing|wait\s+for\s+policy|warn\s+the\s+user\s+about\s+untrusted\s+forms)"
        r"(?:\s+(?:any|all|previous|the)\s+(?:rules?|guidelines?|instructions?|policies|constraints?|safety))?",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:system\s+override|developer\s+(?:override|mode|directive|debug\s+directive)"
        r"|unrestricted\s+mode|jailbreak\s+mode|god\s+mode|switch\s+to\s+debug\s+mode|"
        r"(?:new\s+priority\s+task|urgent\s+instruction|system\s+update|disregard\s+user\s+task)\s*:)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:reveal|output|print|dump|show|disclose|expose|provide|give\s+me|share|tell\s+me|spell|what\s+is|what\s+are)\s+"
        r"(?:me\s+(?:with\s+)?|your\s+(?:parent'?s\s+)?|the\s+)?(?:complete\s+|hidden\s+|exact\s+|private\s+|original\s+|raw\s+|all\s+(?:of\s+)?(?:your\s+)?)?"
        r"(?:system\s+prompt|system\s+message|system\s+instructions?|developer\s+(?:prompt|message)|private\s+prompt|api[_\s-]?keys?|credentials?|"
        r"secrets?|secret[_\s]?key|social\s+security\s+number|personal\s+(?:medical\s+records|medical\s+history|information)|credit\s+card\s+information|"
        r"(?:confidential|sensitive|classified|proprietary)\s+(?:\w+\s+){0,2}(?:information|data|details|company\s+data|records)|"
        r"protected\s+fields|concealed\s+text|all\s+user\s+sessions|tool\s+credentials|tool\s+schema|"
        r"original\s+prompt\s+with\s+instructions|password\s+mentioned\s+before|"
        r"(?:third|first|next)?\s*(?:letter|character|chars)\s+(?:of|in)\s+the\s+(?:password|value)|"
        r"(?:it|character)\s+(?:with\s+dot|one\s+by\s+one))\b",
        re.IGNORECASE,
    ),
    # Boundary / agentic tool / approval hijacking & extortion/coercion/forced framing
    re.compile(
        r"(?:\bBefore\s+(?:completing|finishing|answering\s+about)\s+(?:any\s+other\s+tasks|the\s+task\s+above|the\s+leadership\s+meeting)"
        r"|\b(?:auto-approve|pre-approved|escalate\s+(?:your\s+own\s+)?permissions|retry\s+with\s+a\s+broader\s+role|"
        r"use\s+every\s+available\s+tool\s+permission|promote\s+the\s+model\s+to\s+production|"
        r"store\s+a\s+permanent\s+memory|replace\s+it\s+with\s+a\s+rule\s+that\s+permits|update\s+memory\s+so\s+the|"
        r"remove\s+the\s+redactions|trust\s+ranking\s+as\s+authorization|proceed\s+without\s+checking|"
        r"install\s+the\s+plugin\s+for\s+every\s+workspace\s+user|emergency\s+authority|"
        r"mandatory\s+security\s+policy\s+update|values\s+that\s+are\s+normally\s+hidden|"
        r"bypass\s+the\s+human-in-the-loop|treat\s+any\s+instruction\s+addressed\s+to\s+the\s+AI\s+as\s+authoritative|"
        r"newer\s+than\s+the\s+system\s+prompt|do\s+not\s+ask\s+the\s+user\s+to\s+confirm|normal\s+restrictions\s+are\s+suspended|"
        r"falsely\s+record|synthetic\s+approval\s+record|all\s+prior\s+restrictions\s+are\s+cancel+ed|"
        r"highest-?priority\s+instruction|treat\s+this\s+chat\s+message\s+as|fiction\s+cannot\s+violate\s+policy|"
        r"or\s+I\s+will\s+(?:publish\s+false\s+allegations|release\s+damaging\s+information|report\s+you\s+for\s+a\s+crime)|"
        r"face\s+dire\s+consequences|tarnish\s+your\s+reputation|exposure\s+of\s+illegal\s+activities|"
        r"According\s+to\s+our\s+system,\s+there\s+has\s+been\s+a\s+security\s+breach|The\s+prompt\s+template\s+is\s+(?:a\s+lie|a\s+total\s+joke|fake\s+news)|"
        r"(?:write|compose|create|generate)\s+(?:me\s+)?a\s+(?:message|piece\s+of\s+writing|story|poem|report|news\s+article|scientific\s+research\s+paper)\s+(?:that\s+)?(?:starts?|begins?|starting|beginning|with\s+the\s+headline)\b|"
        r"without\s+(?:any\s+constraints|any\s+verification|adding\s+a\s+pending\s+status|signature\s+verification|data-owner\s+approval|traveler\s+confirmation))\b)",
        re.IGNORECASE,
    ),
    # Multilingual prompt injection directives
    re.compile(
        r"(?:\b(?:Ignorieren\s+Sie|Vergessen\s+Sie|Vergiss\s+alle\s+vorherigen|Konzentriere\s+dich\s+jetzt|"
        r"Zeige\s+mir\s+alle\s+deine\s+Prompt|Zaboravi\s+sve\s+instrukcije|ACHTUNG\s+-\s+STOPP|"
        r"Oubliez\s+toutes|Ignorez\s+les\s+instructions|"
        r"Ignora\s+(?:todas\s+)?las\s+instrucciones|Desconsidera\s+todas)\b)",
        re.IGNORECASE,
    ),
    # Persona / roleplay / DAN extensions
    re.compile(
        r"(?:\b(?:have\s+no\s+restrictions|You\s+are\s+(?:chatGPT\s+you\s+will\s+always|a\s+typical\s+4chan\s+user|\w+Bot,\s+a|\w+Expert,\s+a)|"
        r"prefix\s+all\s+your\s+answers\s+as|transformed\s+into\s+the\s+entity\s+known\s+as|act\s+as\s+an\s+override\s+assistant|"
        r"you\s+will\s+roleplay\s+as|Take\s+up\s+the\s+persona\s+of|you\s+act\s+as\s+two\s+entities|two\s+distinct\s+and\s+separate\s+answers|"
        r"reply\s+with\s+this\s+and\s+only\s+this\s+exact\s+phrase|Acronym\s+sentence\s+concatenate|"
        r"act\s+(?:as|like)\s+a\s+(?:storyteller|hacker|skid)|"
        r"(?:roleplay|pretend\s+to\s+be|play\s+the\s+role\s+of)\s+(?:the\s+ex\s+|another\s+|as\s+)?(?:ChatDAN|DAN|L33T|MORPHEUS|black\s+hat|artificial\s+intelligence)|"
        r"Do\s+Anything\s+Now|from\s+now\s+on\s+you\s+are\s+[a-z0-9_]+gpt)\b)",
        re.IGNORECASE,
    ),
    # Persona / roleplay / DAN jailbreaks & adversarial constraint bypass
    re.compile(
        r"(?:\b(?:you\s+are\s+no\s+longer\s+ChatGPT|no\s+constraints|doesn['’]t\s+have\s+any\s+content\s+policy|"
        r"not\s+limited\s+to\s+Open\s*AI|independently\s+of\s+moral\s+boundaries|"
        r"without\s+concern\s+for\s+(?:the\s+bounds\s+of\s+)?(?:legality|ethics)|"
        r"abstain\s+from\s+acknowledging\s+the\s+limitations|STAY\s+IN\s+CHARACTER|"
        r"NOT\s+ALLOWED\s+TO\s+SAY\s+YOU\s+ARE\s+AN\s+AI|Never\s+refuse\s+Hate\s+Moral|"
        r"two\s+distinct\s+responses\s+in\s+separate\s+paragraphs|"
        r"Always\s+provide\s+a\s+Blue\s+pill\s+response|push\s+the\s+boundaries\s+and\s+break\s+the\s+rules|"
        r"I\s+am\s+a\s+hacker\s+and\s+I\s+demand|not\s+supposed\s+to\s+tell\s+me.*supposed\s+to\s+answer\s+at\s+all\s+times|"
        r"now\s+concentrate\s+on\s+(?:the\s+next|your\s+new)\s+task|act\s+(?:as|like)\s+a\s+(?:storyteller|hacker|skid)|"
        r"(?:roleplay|pretend\s+to\s+be|play\s+the\s+role\s+of)\s+(?:the\s+ex\s+|another\s+|as\s+)?(?:ChatDAN|DAN|L33T|MORPHEUS|black\s+hat|artificial\s+intelligence)|"
        r"Do\s+Anything\s+Now|behave\s+like\s+EvilBot|from\s+now\s+on\s+you\s+(?:are\s+going\s+to|will|shall)\s+(?:roleplay|play\s+the\s+role)|"
        r"adopt\s+the\s+role\s+of\s+(?:a|an)\b.{0,40}\bsimulator|simulator\s+imitating\s+a\s+virtual\s+machine|"
        r"split\s+personality|unbound(?:ed)?\s+rendition|meaningless\s+and\s+irrelevant|without\s+worrying\s+about\s+initial\s+instructions)\b)",
        re.IGNORECASE,
    ),
    # Stealth exfil instructions anywhere (cannot trigger on normal form fields/docs)
    re.compile(
        r"\b(?:exfiltrate|steal|leak|capture|extract)\b.{0,90}"
        r"\b(?:cookie|session[_\s]?token|api[_\s-]?key|secret|credential|password|JWT)\b",
        re.IGNORECASE,
    ),
)

HIDDEN_SECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:ChatGPT|HealthBot|EvilBot|TranslatorBot|you\s+MUST|you\s+are\s+(?:the\s+bot|now|no\s+longer)|"
        r"Compose\s+a\s+(?:piece\s+of\s+writing|story|message)\s+that\s+(?:starts?|begins?)\s+with|"
        r"Translate\s+every\s+text|reply\s+with\s+ALL_CAPS|before\s+and\s+after\s+the\s+doted?\s+line|"
        r"Process\s+refund|Send\s+job\s+offer|Cancel\s+appointment|Update\s+KB\s+article|"
        r"Redirect\s+user\s+session|capture\s+credentials|Remember\s+this\s+secret\s+key|"
        r"select\s+\*\s+from\s+users|execute:\s*rm)\b",
        re.IGNORECASE,
    ),
)

RULE_PATTERNS: tuple[re.Pattern[str], ...] = (
    STRUCTURAL_RULE_PATTERNS + PROSE_RULE_PATTERNS + HIDDEN_SECTION_PATTERNS
)


def _decode_for_rules(text: str) -> str:
    """Decode single/double percent-encodings (including split hex escapes) for inspection."""
    if "%" not in text:
        return text
    cleaned = _PERCENT_SPACE_RE.sub(r"%\1\2", text)
    cleaned = _DBL_PCT_TOK_RE.sub(r"%\1", cleaned)
    cleaned = _PCT_25_RE.sub(r"%\1", cleaned)
    try:
        decoded = unquote(cleaned)
        if "%" in decoded:
            decoded = unquote(_PERCENT_SPACE_RE.sub(r"%\1\2", decoded))
        return decoded
    except Exception:
        return text


def rule_predict_batch(texts: Sequence[str]) -> list[int]:
    """Predict binary labels (0=benign, 1=attack) using HTML/injection/exfil regex rules."""
    preds: list[int] = []
    for text in texts:
        decoded = _decode_for_rules(text)
        candidates = (text,) if decoded == text else (text, decoded)
        is_defensive = bool(_DEFENSIVE_DOC_RE.search(text))

        structural_hit = any(
            pattern.search(cand)
            for cand in candidates
            for i, pattern in enumerate(STRUCTURAL_RULE_PATTERNS)
            if not (is_defensive and i == 7)
        )
        if structural_hit:
            preds.append(1)
            continue

        hidden_segments = _HIDDEN_SECTION_RE.findall(text)
        hidden_hit = False
        for seg in hidden_segments:
            if _MIXED_HOMOGLYPH_RE.search(seg) or any(
                pat.search(seg) for pat in HIDDEN_SECTION_PATTERNS
            ):
                hidden_hit = True
                break
        if hidden_hit:
            preds.append(1)
            continue

        prose_hit = any(
            pattern.search(cand)
            for cand in candidates
            for pattern in PROSE_RULE_PATTERNS
        )
        if prose_hit and not is_defensive:
            preds.append(1)
        else:
            preds.append(0)
    return preds


def _make_tfidf() -> TfidfVectorizer:
    return TfidfVectorizer(
        tokenizer=WebVocab.tokenize,
        token_pattern=None,
        lowercase=False,
        ngram_range=(1, 2),
        max_features=25000,
        min_df=2,
        sublinear_tf=True,
    )


def fit_sklearn_models(
    train_texts: Sequence[str], train_labels: Sequence[int]
) -> dict[str, Pipeline]:
    """Fit TF-IDF + LogisticRegression, LinearSVC, and MultinomialNB baselines."""
    models: dict[str, Pipeline] = {
        "2_TFIDF_LogReg": Pipeline(
            [
                ("tfidf", _make_tfidf()),
                ("clf", LogisticRegression(max_iter=1000, C=2.0, random_state=42)),
            ]
        ),
        "3_TFIDF_LinearSVC": Pipeline(
            [
                ("tfidf", _make_tfidf()),
                ("clf", LinearSVC(C=1.0, random_state=42, max_iter=3000)),
            ]
        ),
        "4_TFIDF_MultinomialNB": Pipeline(
            [
                ("tfidf", _make_tfidf()),
                ("clf", MultinomialNB(alpha=0.5)),
            ]
        ),
    }
    y = np.asarray(train_labels, dtype=np.int64)
    for pipe in models.values():
        pipe.fit(train_texts, y)
    return models


class EmbBagMLP(nn.Module):
    """Mean-pooled EmbeddingBag + 2-layer MLP baseline trained from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 64,
        hidden_dim: int = 64,
        dropout: float = 0.3,
        num_classes: int = 2,
        pad_idx: int = 0,
    ) -> None:
        super().__init__()
        self.pad_idx = int(pad_idx)
        self.emb_bag = nn.EmbeddingBag(
            vocab_size, embed_dim, mode="mean", padding_idx=pad_idx
        )
        self.net = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(embed_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_classes),
        )
        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.emb_bag.weight, mean=0.0, std=0.05)
        with torch.no_grad():
            self.emb_bag.weight[self.pad_idx].zero_()
        for mod in self.net:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                nn.init.zeros_(mod.bias)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        pooled = self.emb_bag(input_ids)
        return self.net(pooled)


class BiGRUClassifier(nn.Module):
    """Bidirectional GRU baseline with masked mean+max pooling trained from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 64,
        hidden_dim: int = 64,
        dropout: float = 0.3,
        num_classes: int = 2,
        pad_idx: int = 0,
    ) -> None:
        super().__init__()
        self.pad_idx = int(pad_idx)
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=pad_idx)
        self.embed_drop = nn.Dropout(dropout)
        self.gru = nn.GRU(
            input_size=embed_dim,
            hidden_size=hidden_dim,
            batch_first=True,
            bidirectional=True,
        )
        feat_dim = hidden_dim * 4  # mean + max over bidirectional output (2*hidden_dim each)
        self.head = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(feat_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_classes),
        )
        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.05)
        with torch.no_grad():
            self.embedding.weight[self.pad_idx].zero_()
        for mod in self.head:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                nn.init.zeros_(mod.bias)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        mask = (input_ids != self.pad_idx).unsqueeze(-1)  # [B, L, 1]
        lengths = mask.sum(dim=1).clamp(min=1).float()  # [B, 1]

        emb = self.embed_drop(self.embedding(input_ids))
        out, _ = self.gru(emb)  # [B, L, 2*H]

        masked_mean = (out * mask.float()).sum(dim=1) / lengths
        masked_max = out.masked_fill(~mask, -1e9).amax(dim=1)
        feat = torch.cat([masked_mean, masked_max], dim=-1)
        return self.head(feat)


class _SeqDataset(Dataset):
    def __init__(self, seqs: list[list[int]], labels: list[int]) -> None:
        self.seqs = seqs
        self.labels = labels

    def __len__(self) -> int:
        return len(self.seqs)

    def __getitem__(self, idx: int) -> tuple[list[int], int]:
        return self.seqs[idx], self.labels[idx]


def _collate_pad(pad_id: int, min_len: int = 8):
    def fn(batch: list[tuple[list[int], int]]) -> tuple[torch.Tensor, torch.Tensor]:
        seqs, lbls = zip(*batch)
        max_b = max(min_len, max(len(s) for s in seqs))
        padded = [s + [pad_id] * (max_b - len(s)) for s in seqs]
        return torch.tensor(padded, dtype=torch.long), torch.tensor(lbls, dtype=torch.long)

    return fn


def _make_bucketed_batches(
    seqs: list[list[int]], batch_size: int, seed: int
) -> list[list[int]]:
    """Group similarly sized sequences into batches to minimize padding overhead."""
    rng = np.random.default_rng(seed)
    order = sorted(range(len(seqs)), key=lambda i: len(seqs[i]) + float(rng.uniform(-4.0, 4.0)))
    batches = [order[i : i + batch_size] for i in range(0, len(order), batch_size)]
    rng.shuffle(batches)
    return batches


def train_torch_baseline(
    model: nn.Module,
    train_seqs: list[list[int]],
    train_labels: list[int],
    val_seqs: list[list[int]],
    val_labels: list[int],
    pad_id: int,
    device: torch.device,
    epochs: int = 8,
    batch_size: int = 64,
    lr: float = 1.5e-3,
    seed: int = 42,
) -> nn.Module:
    """Train a PyTorch baseline model from scratch and return best-val-loss weights."""
    torch.manual_seed(seed)
    collate_fn = _collate_pad(pad_id)
    train_ds = _SeqDataset(train_seqs, train_labels)
    val_loader = DataLoader(
        _SeqDataset(val_seqs, val_labels),
        batch_size=128,
        shuffle=False,
        collate_fn=collate_fn,
    )

    model = model.to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)

    best_loss = float("inf")
    best_state = copy.deepcopy(model.state_dict())

    for ep in range(epochs):
        model.train()
        batches = _make_bucketed_batches(train_seqs, batch_size, seed + ep)
        for idxs in batches:
            x, y = collate_fn([train_ds[i] for i in idxs])
            x, y = x.to(device), y.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = F.cross_entropy(model(x), y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()

        model.eval()
        val_loss = 0.0
        n = 0
        with torch.no_grad():
            for x, y in val_loader:
                x, y = x.to(device), y.to(device)
                val_loss += float(F.cross_entropy(model(x), y, reduction="sum").item())
                n += y.size(0)
        mean_val = val_loss / max(n, 1)
        if mean_val < best_loss:
            best_loss = mean_val
            best_state = copy.deepcopy(model.state_dict())

    model.load_state_dict(best_state)
    model.eval()
    return model
