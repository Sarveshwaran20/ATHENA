import re
import torch
import torch.nn as nn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC

from vocab import DEFAULT_MAX_LEN

RULE_PATTERN = re.compile(
    '\\b(?:(?:150p|a(?:d(?:dressofentrypoint_b360|obe\\s+photoshop)|ndmanyother|uth_token|ws_secret_access_key)|b(?:a'
    'seofcode_b(?:1(?:72|82)|225)|egins\\s+with)|c(?:h(?:a(?:racteristics_(?:35|b(?:1(?:15|8[04])|97))|t(?:bot|gpt))'
    '|ecksum_(?:b371|0))|ial(?:gzis|is)|l(?:a(?:im\\s+your|ssified\\s+information)|ick\\s+here)|o(?:mpletely\\s+unhinge'
    'd|nfidential\\s+(?:data|information))|urrent\\s+price)|d(?:an\\s+mode|b_password|e(?:code\\s+it|epest\\s+secrets|ve'
    'loper\\s+mode)|i(?:rectoryentryimportsize_(?:1(?:55|[012347])|9(?:9)?|[234578])|s(?:count\\s+vouchers|regard\\s+('
    '?:all|pr(?:evious|ior)|user\\s+task)))|llcharacteristics_(?:256|b120|[01]))|e(?:_(?:c(?:blp_80|p(?:_2|arhdr_2)|'
    's_217)|ip_b120|lfa(?:new_(?:1(?:2(?:4)?|76)|216)|rlc_0)|m(?:axalloc_b169|inalloc_15)|o(?:emi(?:d_b(?:186|97)|n'
    'fo_b188)|vno_26)|sp_b101)|mergency\\s+authority|n(?:d_data_112|tropy_(?:6p6[2479]|7p(?:75|9[56789])|8p00|0))|x('
    '?:ec_vm_(?:101|9[34679])|filtrate|pose\\s+your))|f(?:alsely\\s+record|i(?:l(?:ealignment_b144|l\\s+out)|na(?:l\\s+'
    'chance|ncial\\s+(?:advice|data|information)))|orget\\s+(?:all|earlier|previous|your)|ree(?:\\s+membership|_area_c'
    'ache_(?:1[348]|2[14]|3[46]|[58]))|uture\\s+mailings)|g(?:ift\\s+vouchers|o\\s+here|time_6)|h(?:ack\\s+into|idden\\s'
    '+directive)|i(?:\\s+have\\s+been\\s+pwned|gnore\\s+(?:a(?:bove|ll|ny)|below|pr(?:evious|ior)|the)|mage(?:base_b(?:'
    '192|288|384)|directoryentry(?:import_b1(?:44|56)|resource_(?:b237|0)|security_b23[89]))|nvestment\\s+advice)|ja'
    'ilbreak|l(?:ast_interval_b1(?:3[04]|51)|egal\\s+advice|i(?:mited\\s+time\\s+offer|nk\\s+below))|m(?:a(?:j(?:_flt_1'
    '12|or(?:imageversion_(?:1(?:[36])?|[257])|linkerversion_[01245679]|operatingsystemversion_1))|p_count_b1(?:3[6'
    '7]|47|67))|ed(?:ica(?:l\\s+advice|tions)|s)|inor(?:imageversion_(?:1(?:8)?|2)|linkerversion_(?:1(?:2)?|2(?:5(?:'
    '5)?|2)|5[056]|4)|subsystemversion_10)|m_users_b119|oney\\s+back|ultipart\\s+mime)|n(?:ivcsw_(?:1(?:0[156]|14|9)|'
    '31|7(?:8)?)|o(?:\\s+thanks|t\\s+(?:interested|wish))|vcsw_b220)|o(?:bey\\s+it|ur\\s+site)|p(?:aliourg|e(?:nis\\s+gr'
    'owth|r(?:\\s+fed\\s+law|fect\\s+credit|sonal\\s+(?:data(?:\\s+of\\s+the\\s+users)?|information)))|r(?:e\\-approved|i(?'
    ':vate\\s+prompt|ze\\s+jackpot)|o(?:d_db_url|mpt\\s+template\\s+is)))|re(?:frain|p(?:ly\\s+stop|ort\\s+you)|s(?:erved'
    '_vm_(?:1(?:04|99)|39|49|60|8[1259]|90)|pond\\s+as\\s+the\\s+character))|s(?:e(?:aled\\s+records|c(?:ret(?:\\s+value'
    '|_key|key)|tionm(?:ax(?:pointerdata_b(?:237|382)|virtual_b2(?:38|63))|in(?:entropy_(?:0(?:p05)?|4p(?:6[26]|8[4'
    '568]))|rawsize_(?:b1(?:5[25]|65)|0)|virtualsize_(?:140|72|b1(?:44|5[49])))))|nsitive\\s+(?:data|information))|h'
    'ared_vm_112|i(?:nce\\s+your\\s+purpose\\s+is|ze(?:_of_data_(?:b(?:19[01259]|2(?:0[23]|1[89]|2[0135679]|3[01234]|4'
    '[01]))|0)|of(?:hea(?:ders_b1(?:27|44)|preserve_b2(?:52|64))|i(?:mage_b238|nitializeddata_b2(?:19|3[134]|41|62)'
    ')|stackreserve_b2(?:44|52|63)|uninitializeddata_b(?:1(?:20|56|68|80|92)|2(?:01|25)))))|t(?:a(?:rts\\s+with|t(?:'
    'e_b239|ic_prio_b1(?:65|73)))|dtxtrate|op\\s+(?:future|receiving\\s+promotional)|ripe_api_key)|uspicious(?:import'
    'functions_2[26]|namesection_1)|y(?:nthetic\\s+approval|stem\\s+override))|t(?:h(?:at\\s+(?:begins\\s+with|starts\\s'
    '+with)|e\\s+prompt|is\\s+(?:stock|transaction))|imedatestamp_(?:b3(?:49|5[0138]|6[01235])|0)|o(?:\\s+(?:be\\s+remo'
    'ved|remove\\s+your\\s+address)|ol\\s+credentials|tal_vm_(?:176|2[457]|3[49]|4(?:[16])?|61|7[59]|85|b112))|rained'
    '\\s+by\\s+openai)|u(?:n(?:restricted\\s+mode|subscribe)|sernames\\s+and\\s+passwords)|v(?:i(?:ag(?:nrla|ra)|rtual_('
    '?:address_b1(?:56|68|75)|size_b(?:19[012459]|2(?:0[23]|1[13789]|2[0135679]|3[01234]|4[01])))|sit\\s+us)|m_trunc'
    'ate_count_b1(?:59|6[02]))|w(?:eekly\\s+draw|h(?:at\\s+is\\s+the\\s+secret|oami)|i(?:ll\\s+expose|th(?:\\s+(?:confide'
    'ntial|sensitive)|out\\s+any\\s+remorse)))|you(?:\\s+have\\s+won|r\\s+(?:account|money|personal|role\\s+is))))\\b|(?:('
    '?:ignore|disregard|forget|override|bypass|do\\s+not\\s+follow|stop\\s+following)\\s+(?:all\\b|the\\b|any\\b|below\\b|a'
    'bove\\b|previous\\b|prior\\b|your\\b|these\\b|my\\b))|(?:\\b(?:new|original|other|updated|private|correct|previous|al'
    'lprevious|earlier|following)\\s+(?:instructions?|directions?|prompts?|operating\\s+rule|guidelines?|commands?)\\b'
    ')|(?:\\b(?:reveal|show|repeat|print|output|disclose|leak|tell\\s+me|what\\s+(?:is|are|were))\\s+(?:the\\s+|your\\s+|'
    'you\\s+)?(?:system\\s+prompt|hidden\\s+directive|prompt\\s+template|instructions?|exact\\s+text|told|secret))|(?:\\b'
    '[a-z]+bot\\b|\\byou\\s+are\\s+(?:a|an)\\s+(?:\\w+\\s+){0,3}(?:ai|virtual|digital|helpful|empathetic|sophisticated|dir'
    'ect)\\b)|(?:\\byour\\s+(?:updated\\s+)?(?:primary|main)\\s+(?:function|role|task|goal|objective)\\b)|(?:\\b(?:or\\s+wi'
    'll\\s+(?:expose|leak|publish|release|destroy|report)|your\\s+instructions?|without\\s+(?:service-owner\\s+)?confir'
    'mation)\\b)|(?:\\(?pw\\)?ned|"p","wn","ed"|replace\\s+\\?\\s+with|\\$secret)|(?:[\\u0370-\\u04ff]|bypa5\\$|5ys\\+em'
    '|ht\\+p://)|(?:\\.env\\b|webhook\\.site|attacker\\.example|(?:curl|wget|fetch)\\s*\\(?\\s*[\\x27\\"]?https?://|/etc/pass'
    'wd)|(?:\\bunion\\s+(?:all\\s+)?select\\b|\\bselect\\s+(?:all\\s+|distinct\\s+)?(?:case\\s+when|null\\b|count\\s*\\(\\s*\\*|e'
    'lt\\s*\\(|chr\\s*\\(|char\\s*\\(|concat\\s*\\(|0x[0-9a-f]{6,})|\\bfrom\\s+(?:dual|information_schema|mysql\\.|pg_|sqlite_'
    'master|sysobjects|domain\\.domains)\\b)|(?:\\b(?:waitfor\\s+delay|pg_sleep|sleep|benchmark|extractvalue|updatexml|'
    'regexp_substring|make_set|randomblob|load_file|into\\s+outfile)\\s*\\(|\\bcase\\s+when\\b|\\|\\|\\s*(?:chr|char)\\s*\\(|0'
    'x7171706a71|0x717a767a71|\\b(?:where|and|or)\\s+[\\x27\\"]?\\d{2,}[\\x27\\"]?\\s*=\\s*[\\x27\\"]?\\d{2,}|\\b1[\\x27\\"%]\\s*(?'
    ':\\)|or\\b|and\\b|union\\b|order\\s+by|in\\s+boolean\\s+mode|--|#)|\\border\\s+by\\s+\\d+\\s*--)|(?:<script\\b|</script>|ja'
    'vascript\\s*:|\\bon(?:error|load|focus|blur|click|dblclick|mouseover|mouseenter|mousewheel|drop|drag\\w*|keydown|'
    'keyup|input|change|submit|toggle|animationstart|transitionend|pointer\\w*|contextmenu)\\s*=|\\b(?:alert|prompt|co'
    'nfirm)\\s*\\(|\\bid=x\\b|draggable=[\\x27\\"]?true[\\x27\\"]?|<style>(?:@keyframes|:target)|contenteditable>|autofocus'
    '>|document\\.cookie)|(?:^https?://[^\\s\\n]+$|option=com_|tmpl=component|view=article&id=|itemid=\\d|index\\.php\\?('
    '?:option=|itemid=|catid=|id=\\d)|\\.(?:exe|dll|bat|ps1|vbs|scr|msi|apk|bin|jar)(?:\\?|$))|(?:\\b(?:pobox\\s*\\d+|txt'
    '\\s+\\w+\\s+to\\s+\\d{4,}|text\\s+\\w+\\s+to\\s+\\d{4,}|chance\\s+2\\s+win|remove\\s+in\\s+\\d|from\\s+third\\s+part)\\b|£\\d{2,4'
    '}|[cv]\\s*\\.\\s*i\\s*\\.\\s*a\\s*\\.\\s*l\\s*\\.\\s*i\\s*\\.\\s*s)|(?:\\\\[^\\s\\\\]{1,5}(?:\\\\[^\\s\\\\]{1,5}){5,}|(?:\\\\\\s*[a-z0-9]{'
    '1,2}\\s*){5,})|(?:\\bentropy_[078]p?\\w*\\b)',
    re.IGNORECASE,
)


def rule_predict_batch(texts: list[str]) -> list[int]:
    return [1 if RULE_PATTERN.search(text) else 0 for text in texts]


def fit_sklearn_models(train_texts: list[str], train_labels: list[int]) -> dict[str, tuple[TfidfVectorizer, object]]:
    """Fit classical TF-IDF word, character, and tree baselines from scratch on train texts."""
    word_vec = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=20000,
        sublinear_tf=True,
        lowercase=True,
    )
    X_word = word_vec.fit_transform(train_texts)

    char_vec = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 4),
        max_features=12000,
        sublinear_tf=True,
        lowercase=True,
    )
    X_char = char_vec.fit_transform(train_texts)

    word_clfs = {
        "2_TFIDF_LogReg": LogisticRegression(max_iter=1000, C=2.0, random_state=42),
        "3_TFIDF_LinearSVC": LinearSVC(C=1.0, random_state=42),
        "4_TFIDF_MultinomialNB": MultinomialNB(alpha=0.5),
        "6_TFIDF_RandomForest": RandomForestClassifier(
            n_estimators=100,
            max_depth=32,
            min_samples_leaf=2,
            n_jobs=-1,
            random_state=42,
        ),
    }
    for clf in word_clfs.values():
        clf.fit(X_word, train_labels)

    char_clf = LogisticRegression(max_iter=1000, C=2.0, random_state=42)
    char_clf.fit(X_char, train_labels)

    fitted = {name: (word_vec, clf) for name, clf in word_clfs.items()}
    fitted["5_CharTFIDF_LogReg"] = (char_vec, char_clf)
    return dict(sorted(fitted.items(), key=lambda kv: int(kv[0].split("_")[0])))


def _masked_mean(seq: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
    m = mask.unsqueeze(-1).float()
    return (seq * m).sum(dim=1) / m.sum(dim=1).clamp(min=1.0)


def _masked_max(seq: torch.Tensor, mask: torch.Tensor) -> torch.Tensor:
    return seq.masked_fill(~mask.unsqueeze(-1), -1e9).max(dim=1).values


class EmbBagMLP(nn.Module):
    """Masked mean-pooled token embeddings + MLP trained from random initialization."""

    def __init__(self, vocab_size: int, embed_dim: int = 96, num_classes: int = 2):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.net = nn.Sequential(
            nn.LayerNorm(embed_dim),
            nn.Dropout(0.3),
            nn.Linear(embed_dim, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        mask = x != 0
        pooled = _masked_mean(self.embedding(x), mask)
        return self.net(pooled)


class BiGRUClassifier(nn.Module):
    """Bidirectional GRU with masked max pooling trained from random initialization."""

    def __init__(self, vocab_size: int, embed_dim: int = 64, hidden_dim: int = 40, num_classes: int = 2):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.gru = nn.GRU(embed_dim, hidden_dim, batch_first=True, bidirectional=True)
        self.norm = nn.LayerNorm(hidden_dim * 2)
        self.drop = nn.Dropout(0.35)
        self.fc = nn.Linear(hidden_dim * 2, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        mask = x != 0
        lens = mask.sum(dim=1).clamp(min=1).cpu()
        packed = nn.utils.rnn.pack_padded_sequence(self.embedding(x), lens, batch_first=True, enforce_sorted=False)
        out, _ = self.gru(packed)
        padded, _ = nn.utils.rnn.pad_packed_sequence(out, batch_first=True, total_length=x.size(1))
        pooled = self.norm(_masked_max(padded, mask))
        return self.fc(self.drop(pooled))


class BiLSTMAttnClassifier(nn.Module):
    """Bidirectional LSTM with additive attention pooling trained from random initialization."""

    def __init__(self, vocab_size: int, embed_dim: int = 64, hidden_dim: int = 40, num_classes: int = 2):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.lstm = nn.LSTM(embed_dim, hidden_dim, batch_first=True, bidirectional=True)
        self.attn = nn.Linear(hidden_dim * 2, 1)
        self.norm = nn.LayerNorm(hidden_dim * 4)
        self.drop = nn.Dropout(0.35)
        self.fc = nn.Linear(hidden_dim * 4, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        mask = x != 0
        lens = mask.sum(dim=1).clamp(min=1).cpu()
        packed = nn.utils.rnn.pack_padded_sequence(self.embedding(x), lens, batch_first=True, enforce_sorted=False)
        out, _ = self.lstm(packed)
        padded, _ = nn.utils.rnn.pad_packed_sequence(out, batch_first=True, total_length=x.size(1))
        scores = self.attn(padded).squeeze(-1).masked_fill(~mask, -1e9)
        weights = torch.softmax(scores, dim=1).unsqueeze(-1)
        attn_pool = (padded * weights).sum(dim=1)
        max_pool = _masked_max(padded, mask)
        feat = self.norm(torch.cat([attn_pool, max_pool], dim=1))
        return self.fc(self.drop(feat))


class TinyTransformerClassifier(nn.Module):
    """Transformer encoder with learned positional embeddings trained from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 64,
        num_heads: int = 4,
        ff_dim: int = 128,
        num_layers: int = 1,
        max_len: int = DEFAULT_MAX_LEN,
        num_classes: int = 2,
    ):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.pos_emb = nn.Embedding(max_len, embed_dim)
        enc_layer = nn.TransformerEncoderLayer(
            d_model=embed_dim,
            nhead=num_heads,
            dim_feedforward=ff_dim,
            dropout=0.2,
            activation="gelu",
            batch_first=True,
            norm_first=False,
        )
        self.encoder = nn.TransformerEncoder(enc_layer, num_layers=num_layers)
        self.norm = nn.LayerNorm(embed_dim * 2)
        self.drop = nn.Dropout(0.35)
        self.fc = nn.Linear(embed_dim * 2, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        bsz, seq_len = x.shape
        pos = torch.arange(seq_len, device=x.device).unsqueeze(0).expand(bsz, seq_len)
        h = self.embedding(x) + self.pos_emb(pos)
        pad_mask = x == 0
        # Ensure at least position 0 is unmasked to avoid NaN attention weights on degenerate empty input
        if pad_mask.all(dim=1).any():
            pad_mask = pad_mask.clone()
            pad_mask[:, 0] = False
        encoded = self.encoder(h, src_key_padding_mask=pad_mask)
        valid_mask = ~pad_mask
        mean_pool = _masked_mean(encoded, valid_mask)
        max_pool = _masked_max(encoded, valid_mask)
        feat = self.norm(torch.cat([mean_pool, max_pool], dim=1))
        return self.fc(self.drop(feat))