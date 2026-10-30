"""Tests for :mod:`endpoint.ml_classifier`.

Run with::

    python3 -m unittest discover -s tests
    python3 -m unittest tests.test_ml_classifier -v

Scope note: these tests prove the model *works as an implementation* -- the
features are total, training reduces loss, the held-out split is clean and the
artefact round-trips.  They cannot prove real-world accuracy, because the
corpus is synthetic (see the module docstring of ``endpoint.ml_classifier``).
"""

import ast
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from math import isclose
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from endpoint import ml_classifier as ml  # noqa: E402

_MODULE_PATH = Path(ml.__file__).resolve()
_TMP: str | None = None

# A CLI-passed seed is only used if it is an integer.
try:
    _SEED = int(sys.argv[sys.argv.index("--seed") + 1])
except (ValueError, IndexError):
    _SEED = 1337

# Accuracy floor. Synthetic held-out metrics detect implementation regressions
# only; they are not evidence of field accuracy.
ACCURACY_FLOOR = 0.85


def setUpModule() -> None:
    """Point WARDEN_DATA_DIR at a temp dir so tests never touch real state."""
    global _TMP
    _TMP = tempfile.mkdtemp(prefix="warden-ml-tests-")
    os.environ["WARDEN_DATA_DIR"] = _TMP
    ml.reset_model_cache()


def tearDownModule() -> None:
    ml.reset_model_cache()
    if _TMP:
        shutil.rmtree(_TMP, ignore_errors=True)
    os.environ.pop("WARDEN_DATA_DIR", None)


class FeatureTests(unittest.TestCase):
    """extract_features must be pure, total and sized correctly."""

    def test_feature_count_is_at_least_18_and_matches_extractor(self):
        self.assertGreaterEqual(len(ml.FEATURE_NAMES), 18)
        self.assertEqual(len(set(ml.FEATURE_NAMES)), len(ml.FEATURE_NAMES))
        for url in (
            "https://github.com/rust-lang/rust",
            "http://a.b.c.d.example.co.uk/x/y?z=1",
            "",
        ):
            self.assertEqual(len(ml.extract_features(url)), len(ml.FEATURE_NAMES))
            self.assertEqual(len(ml.extract_features(url)), len(ml.FEATURE_NAMES))

    def test_extract_features_is_deterministic(self):
        url = "http://user@paypa1-secure.top:8080/a/b/c?token=abc123#frag"
        first = ml.extract_features(url)
        second = ml.extract_features(url)
        self.assertEqual(first, second)
        self.assertTrue(all(value == value for value in first))  # no NaN

    def test_extract_features_returns_finite_floats_in_range(self):
        for url in (
            "https://www.pornhub.com/view_video.php?viewkey=1234567890",
            "http://192.0.2.10/login",
            "https://xn--pypal-4ve.com/login",
            "https://bit.ly/aBc123",
            "http://evil.top/download/invoice.exe?x=" + "9" * 500,
        ):
            features = ml.extract_features(url)
            self.assertEqual(len(features), len(ml.FEATURE_NAMES))
            for name, value in zip(ml.FEATURE_NAMES, features):
                self.assertIsInstance(value, float, name)
                self.assertFalse(value != value, f"{name} is NaN")
                self.assertLessEqual(abs(value), 1e6, name)

    def test_extract_features_never_raises_on_hostile_input(self):
        class Noisy:
            def __str__(self):
                raise RuntimeError("boom")

        class Bytesy:
            def __bytes__(self):
                return b"http://example.com/"

        junk = [
            None,
            "",
            "   ",
            "\t\n\r\x00",
            b"bytes",
            bytearray(b"http://x.y/z"),
            memoryview(b"http://x.y/z"),
            0,
            -1,
            3.14159,
            10 ** 40,
            True,
            object(),
            Noisy(),
            Bytesy(),
            [],
            {},
            (),
            set(),
            "\x00\x01\x02\xff\xfe",
            "http://\x00\x01/",
            "http://exa mple.com/ path",
            "http:///",
            "http://",
            "://///",
            "http://[::1]:99999/x",
            "http://%%%zz%%",
            "javascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "mailto:someone@example.com",
            "file:///C:/Windows/System32/drivers/etc/hosts",
            "ftp://user:pass@host.example/pub",
            "https://exa\u202emple.com/\u202e" + "gnp.exe",
            "\uff58\uff59\uff5a.example.com",
            "a" * 100_000,
            "http://" + ".".join(["label"] * 500) + "/x",
            "http://exam" + "ple.com:8080:9090/x",
            "https://" + "9" * 3000 + ".com",
            "\x00" * 5000,
        ]
        for value in junk:
            with self.subTest(value=repr(value)[:60]):
                features = ml.extract_features(value)
                self.assertEqual(len(features), len(ml.FEATURE_NAMES))
                self.assertTrue(all(f == f for f in features))

    def test_control_characters_and_non_ascii_do_not_break_extraction(self):
        values = [
            "\x00\x01\x02control",
            "\x1b[31mansi\x1b[0m",
            "\u202eRTL override https://example.com/",
            "\u00e9\u00e8\u00ea.example.fr/actualit\u00e9s",
            "\u4e2d\u6587.example.cn/\u4e3b\u9875",
            "\U0001f600.example.com/",
        ]
        for value in values:
            with self.subTest(value=value[:20]):
                features = ml.extract_features(value)
                self.assertEqual(len(features), len(ml.FEATURE_NAMES))

    def test_length_features_saturate_rather_than_explode(self):
        tiny = ml.extract_features("")
        huge = ml.extract_features("http://example.com/" + "a" * 100_000)
        index = ml.FEATURE_NAMES.index("url_length")
        self.assertEqual(tiny[index], 0.0)
        self.assertEqual(huge[index], 1.0)

    def test_adult_token_matches_exact_dns_labels_only(self):
        index = ml.FEATURE_NAMES.index("adult_label_token")

        def adult(url):
            return ml.extract_features(url)[index]

        # exact hyphen-separated label -> positive
        self.assertEqual(adult("http://sex.example.com/"), 1.0)
        self.assertEqual(adult("https://sex-videos.com/"), 1.0)
        self.assertEqual(adult("https://www.porn-stream.net/watch/1"), 1.0)
        self.assertEqual(adult("https://nude-gallery.top/gallery/1"), 1.0)
        # known adult registrable domains -> positive via their compound token
        self.assertEqual(adult("https://www.pornhub.com/"), 1.0)
        self.assertEqual(adult("https://www.xvideos.com/video1/x"), 1.0)
        # substrings of ordinary words must NOT match
        self.assertEqual(adult("https://essex.gov.uk/council-tax"), 0.0)
        self.assertEqual(adult("https://www.sussex.ac.uk/study"), 0.0)
        self.assertEqual(adult("https://sexed.example/curriculum"), 0.0)
        self.assertEqual(adult("https://sexualhealth.example/clinic"), 0.0)
        self.assertEqual(adult("https://sexton.example/funeral-notices"), 0.0)
        self.assertEqual(adult("https://unisex.example/salon"), 0.0)
        self.assertEqual(adult("https://github.com/rust-lang/rust"), 0.0)
        self.assertEqual(adult(None), 0.0)

    def test_required_individual_features_behave(self):
        def feature(url, name):
            return ml.extract_features(url)[ml.FEATURE_NAMES.index(name)]

        self.assertEqual(feature("http://192.0.2.10/login", "host_is_ip_literal"), 1.0)
        self.assertEqual(feature("http://0x7f000001/", "host_is_ip_literal"), 1.0)
        self.assertEqual(feature("http://example.com/", "host_is_ip_literal"), 0.0)
        self.assertEqual(
            feature("http://paypal.com@evil.tk/login", "at_in_authority"), 1.0
        )
        self.assertEqual(feature("http://paypal.com/login", "at_in_authority"), 0.0)
        self.assertEqual(
            feature("https://xn--pypal-4ve.com/", "punycode_host"), 1.0
        )
        self.assertEqual(feature("https://\u00e9xample.com/", "non_ascii_host"), 1.0)
        self.assertEqual(feature("https://bit.ly/aBc123", "url_shortener_host"), 1.0)
        self.assertEqual(
            feature("http://evil.top/download/setup.exe", "download_extension"), 1.0
        )
        self.assertEqual(
            feature("http://evil.top/download/guide.pdf", "download_extension"), 0.0
        )
        self.assertEqual(feature("http://evil.top/login", "suspicious_tld"), 1.0)
        self.assertEqual(feature("https://github.com/login", "suspicious_tld"), 0.0)
        self.assertEqual(feature("https://github.com/about", "credential_token"), 0.0)
        self.assertEqual(feature("https://github.com/login", "credential_token"), 1.0)
        self.assertEqual(feature("https://evil.top/login", "credential_token"), 1.0)
        self.assertEqual(
            feature("http://evil.top/login", "insecure_http_with_credentials"), 1.0
        )
        self.assertEqual(
            feature("https://evil.top/login", "insecure_http_with_credentials"), 0.0
        )
        blob = "3f9a2c7d8b1e4f60a2c3d4e5f6071829"
        self.assertEqual(feature(f"https://evil.top/{blob}/login", "long_hex_token"), 1.0)
        # a long run of DECIMAL digits is an ordinary id, not a hex token
        self.assertEqual(
            feature("https://example.com/" + "1" * 24 + "/x", "long_hex_token"), 0.0
        )
        self.assertEqual(
            feature("https://evil.top/" + "a" * 8 + "/x", "long_hex_token"), 0.0
        )

    def test_all_length_and_count_features_are_present_and_normalised(self):
        features = ml.extract_features(
            "https://sub.example.co.uk:443/a/b/c?q=1&r=2#frag"
        )
        for name, value in zip(ml.FEATURE_NAMES, features):
            if name in {
                "url_length", "host_length", "path_length", "query_length",
                "dot_count", "hyphen_count", "digit_count", "host_digit_ratio",
                "subdomain_depth", "path_segment_count",
                "registrable_hyphen_count", "longest_label_length",
                "host_entropy", "query_digit_ratio",
            }:
                self.assertGreaterEqual(value, 0.0, name)
                self.assertLessEqual(value, 1.0, name)


class CorpusTests(unittest.TestCase):
    """The corpus is synthetic; it must at least be balanced and honest."""

    def test_corpus_is_balanced_and_large_enough(self):
        corpus = ml.build_corpus()
        self.assertEqual(corpus, ml.TRAINING_CORPUS)
        self.assertGreaterEqual(len(corpus), 14_900)
        self.assertLessEqual(len(corpus), 15_100)
        positives = sum(1 for _, label in corpus if label == 1)
        negatives = sum(1 for _, label in corpus if label == 0)
        self.assertGreaterEqual(positives, 0.45 * len(corpus))
        self.assertLessEqual(positives, 0.55 * len(corpus))
        self.assertEqual(positives + negatives, len(corpus))
        self.assertEqual({0, 1}, {label for _, label in corpus})

    def test_corpus_is_deterministic_and_deduplicated(self):
        self.assertEqual([u for u, _ in ml.build_corpus()], [u for u, _ in ml.TRAINING_CORPUS])
        urls = [u for u, _ in ml.build_corpus()]
        self.assertEqual(len(urls), len(set(urls)))

    def test_no_single_feature_separates_the_classes(self):
        """A lazily separable corpus would flatter the model. Check it is not."""
        corpus = ml.build_corpus()
        rows = [ml.extract_features(url) for url, _ in corpus]
        labels = [label for _, label in corpus]
        n = len(corpus)
        for index, name in enumerate(ml.FEATURE_NAMES):
            for target in (0, 1):
                values = [rows[i][index] for i in range(n) if labels[i] == target]
                if not values:
                    continue
                constant = max(values) == min(values)
                if constant and max(values) == 1.0:
                    others = [
                        rows[i][index] for i in range(n) if labels[i] != target
                    ]
                    # A binary feature that is always 1 for one class is a
                    # perfect separator only if it is never 1 for the other.
                    self.assertIn(
                        0.0,
                        others,
                        f"{name} perfectly separates the classes",
                    )
        # Cheap TLDs must appear in both classes, or the model can cheat.
        for target in (0, 1):
            tlds = [
                ml._tld_of(ml._registrable_domain(ml._parse_url(url)["host"]))
                for url, label in corpus
                if label == target
            ]
            share = sum(1 for t in tlds if t in ml._SUSPICIOUS_TLDS) / len(tlds)
            self.assertGreater(share, 0.25, f"class {target} has too few cheap TLDs")
            self.assertLess(share, 0.80, f"class {target} is a cheap-TLD giveaway")


class TrainingTests(unittest.TestCase):
    """The optimiser, the split and the reported metrics."""

    @classmethod
    def setUpClass(cls):
        cls.results = ml.train_and_evaluate(seed=_SEED)

    def test_train_reduces_loss_across_epochs(self):
        history = ml.LogisticClassifier(3, seed=1).train(
            [[0.0, 0.0, 0.0], [1.0, 1.0, 1.0], [0.2, 0.1, 0.0], [0.9, 0.8, 1.0]],
            [0, 1, 0, 1],
            epochs=300,
        )
        self.assertIn("loss_history", history)
        self.assertGreater(len(history["loss_history"]), 2)
        self.assertLess(
            history["final_loss"],
            history["initial_loss"],
            "gradient descent must reduce the loss",
        )
        self.assertLess(history["final_loss"], 0.5)
        # loss should not grow monotonically as it converges
        self.assertGreaterEqual(history["loss_history"][0], history["loss_history"][-1])

    def test_train_loss_decreases_on_the_real_corpus(self):
        corpus = ml.build_corpus()
        train_rows, _test_rows, _ = ml._split_train_test(corpus, seed=_SEED)
        model = ml.LogisticClassifier(len(ml.FEATURE_NAMES))
        history = model.train(
            [ml.extract_features(url) for url, _ in train_rows],
            [label for _, label in train_rows],
            epochs=400,
        )
        print(
            f"\n  [train] initial_loss={history['initial_loss']:.4f} "
            f"final_loss={history['final_loss']:.4f} "
            f"n_train={history['n_train']}"
        )
        self.assertLess(history["final_loss"], history["initial_loss"])
        self.assertLess(history["final_loss"], 0.5)

    def test_held_out_metrics_exist_and_clear_the_floor(self):
        results = self.results
        for key in (
            "accuracy", "precision", "recall", "f1",
            "n_train", "n_test", "epochs", "final_loss",
        ):
            self.assertIn(key, results)
        for key in ("accuracy", "precision", "recall", "f1"):
            self.assertGreaterEqual(results[key], 0.0)
            self.assertLessEqual(results[key], 1.0)
        print(
            "\n  [held-out, synthetic corpus] "
            f"accuracy={results['accuracy']:.4f} "
            f"precision={results['precision']:.4f} "
            f"recall={results['recall']:.4f} "
            f"f1={results['f1']:.4f} "
            f"n_train={results['n_train']} n_test={results['n_test']} "
            f"epochs={results['epochs']} final_loss={results['final_loss']:.4f} "
            f"confusion={results['confusion']}\n"
            "  (synthetic generated corpus -- real-world accuracy is UNPROVEN)"
        )
        self.assertGreaterEqual(
            results["accuracy"],
            ACCURACY_FLOOR,
            f"held-out accuracy {results['accuracy']:.4f} < floor {ACCURACY_FLOOR}",
        )
        self.assertGreaterEqual(results["n_test"], 40)
        self.assertGreaterEqual(results["n_train"], 200)

    def test_train_and_evaluate_is_deterministic(self):
        first = ml.train_and_evaluate(seed=_SEED)
        second = ml.train_and_evaluate(seed=_SEED)
        self.assertEqual(first["accuracy"], second["accuracy"])
        self.assertEqual(first["final_loss"], second["final_loss"])
        self.assertEqual(
            first["model_object"].weights, second["model_object"].weights
        )

    def test_split_is_disjoint_and_metrics_come_from_held_out_data_only(self):
        corpus = ml.build_corpus()
        train_rows, test_rows, removed = ml._split_train_test(corpus, seed=_SEED)

        train_urls = {url for url, _ in train_rows}
        test_urls = {url for url, _ in test_rows}
        self.assertFalse(
            train_urls & test_urls, "the same URL appears in both splits"
        )

        # No host may appear on both sides: that is the leakage that flatters
        # synthetic corpora, so it is asserted structurally, not just by URL.
        train_hosts = {ml._parse_url(url)["host"] for url, _ in train_rows}
        test_hosts = {ml._parse_url(url)["host"] for url, _ in test_rows}
        self.assertFalse(
            train_hosts & test_hosts, "host leakage between train and test"
        )
        self.assertEqual(removed, 0)
        self.assertEqual(len(train_rows) + len(test_rows), len(corpus))
        for rows in (train_rows, test_rows):
            self.assertEqual({label for _, label in rows}, {0, 1})

        # Recompute the metrics from the held-out rows and the same model: the
        # reported numbers must be reproducible from held-out data alone.
        model = self.results["model_object"]
        labels = [label for _, label in test_rows]
        predictions = [
            1
            if model.predict_proba(ml.extract_features(url)) >= 0.5
            else 0
            for url, _ in test_rows
        ]
        recomputed = ml._metrics_from_predictions(labels, predictions)
        self.assertEqual(recomputed["tp"], self.results["confusion"]["tp"])
        self.assertEqual(recomputed["fp"], self.results["confusion"]["fp"])
        self.assertEqual(recomputed["tn"], self.results["confusion"]["tn"])
        self.assertEqual(recomputed["fn"], self.results["confusion"]["fn"])
        self.assertTrue(isclose(recomputed["accuracy"], self.results["accuracy"]))

    def test_metrics_from_predictions_maths(self):
        metrics = ml._metrics_from_predictions([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0])
        self.assertEqual(metrics["tp"], 2)
        self.assertEqual(metrics["fn"], 1)
        self.assertEqual(metrics["fp"], 1)
        self.assertEqual(metrics["tn"], 2)
        self.assertTrue(isclose(metrics["accuracy"], 4 / 6))
        self.assertTrue(isclose(metrics["precision"], 2 / 3))
        self.assertTrue(isclose(metrics["recall"], 2 / 3))
        self.assertTrue(isclose(metrics["f1"], 2 / 3))
        self.assertEqual(ml._metrics_from_predictions([], [])["accuracy"], 0.0)


class PersistenceTests(unittest.TestCase):
    """save/load must be a faithful round trip."""

    def _trained_model(self):
        corpus = ml.build_corpus()
        train_rows, _test_rows, _ = ml._split_train_test(corpus, seed=_SEED)
        model = ml.LogisticClassifier(len(ml.FEATURE_NAMES), seed=_SEED)
        model.train(
            [ml.extract_features(url) for url, _ in train_rows],
            [label for _, label in train_rows],
            epochs=120,
        )
        return model

    def test_save_load_roundtrip_preserves_predictions(self):
        model = self._trained_model()
        urls = [
            "https://github.com/rust-lang/rust",
            "http://sex.example.com/",
            "http://paypa1.com/login",
            "https://bit.ly/aBc123",
            "http://192.0.2.10/login",
            "https://essex.gov.uk/council-tax",
            "https://adult-education.example/courses",
            "https://xn--pypal-4ve.com/verify",
            "",
            None,
        ]
        before = [model.predict_proba(ml.extract_features(u)) for u in urls]

        path = Path(tempfile.mkdtemp(prefix="warden-ml-weights-")) / "ml_weights.json"
        try:
            model.save(path)
            self.assertTrue(path.exists())
            reloaded = ml.LogisticClassifier.load(path)
            self.assertEqual(reloaded.n_features, model.n_features)
            self.assertEqual(reloaded.weights, model.weights)
            self.assertEqual(reloaded.bias, model.bias)
            self.assertEqual(reloaded.mean, model.mean)
            self.assertEqual(reloaded.std, model.std)
            after = [reloaded.predict_proba(ml.extract_features(u)) for u in urls]
            for original, restored in zip(before, after):
                self.assertLessEqual(
                    abs(original - restored),
                    1e-9,
                    "save/load must preserve predictions to 1e-9",
                )
        finally:
            shutil.rmtree(path.parent, ignore_errors=True)

    def test_save_creates_parent_directories(self):
        model = ml.LogisticClassifier(2, seed=1)
        model.train([[0.0, 1.0], [1.0, 0.0]], [0, 1], epochs=5)
        nested = (
            Path(tempfile.mkdtemp(prefix="warden-ml-weights-"))
            / "deep"
            / "nested"
            / "ml_weights.json"
        )
        try:
            model.save(nested)
            self.assertTrue(nested.exists())
            ml.LogisticClassifier.load(nested)
        finally:
            shutil.rmtree(nested.parents[2], ignore_errors=True)

    def test_load_rejects_corrupt_or_mismatched_weights(self):
        path = Path(tempfile.mkdtemp(prefix="warden-ml-bad-")) / "bad.json"
        try:
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(Exception):
                ml.LogisticClassifier.load(path)

            path.write_text(
                '{"n_features": 3, "weights": [1.0], "mean": [0.0, 0.0, 0.0],'
                ' "std": [1.0, 1.0, 1.0], "bias": 0.0}',
                encoding="utf-8",
            )
            with self.assertRaises(Exception):
                ml.LogisticClassifier.load(path)
        finally:
            shutil.rmtree(path.parent, ignore_errors=True)


class SingletonTests(unittest.TestCase):
    """get_model must honour WARDEN_DATA_DIR and cache its weights."""

    def test_get_model_uses_the_warden_data_dir_override(self):
        self.assertEqual(ml.weights_path().parent, Path(os.environ["WARDEN_DATA_DIR"]))
        model = ml.get_model(reload=True)
        self.assertEqual(model.n_features, len(ml.FEATURE_NAMES))
        self.assertTrue(ml.weights_path().exists(), "weights should be cached")

        # A second call returns the cached singleton without retraining.
        self.assertIs(ml.get_model(), model)

    def test_get_model_reloads_when_the_data_dir_changes(self):
        first = ml.get_model()
        first_path = ml.weights_path()
        other = tempfile.mkdtemp(prefix="warden-ml-other-")
        previous = os.environ["WARDEN_DATA_DIR"]
        try:
            os.environ["WARDEN_DATA_DIR"] = other
            self.assertNotEqual(ml.weights_path(), first_path)
            second = ml.get_model()
            self.assertIsNot(second, first)
            self.assertTrue(Path(other, "ml_weights.json").exists())
        finally:
            os.environ["WARDEN_DATA_DIR"] = previous
            ml.reset_model_cache()
            shutil.rmtree(other, ignore_errors=True)

    def test_loading_a_cached_weights_file_reproduces_predictions(self):
        model = ml.get_model(reload=True)
        url = "http://paypa1-secure.top/login"
        original = model.predict_proba(ml.extract_features(url))
        ml.reset_model_cache()
        reloaded = ml.get_model()
        self.assertLessEqual(
            abs(original - reloaded.predict_proba(ml.extract_features(url))), 1e-9
        )


class PredictUrlTests(unittest.TestCase):
    """predict_url is the integration surface: it must never raise."""

    DOCUMENTED_KEYS = {"probability", "block", "model", "top_features"}

    @classmethod
    def setUpClass(cls):
        cls.model = ml.get_model()

    def test_returns_documented_keys_and_types(self):
        result = ml.predict_url("http://paypa1.com/login")
        for key in self.DOCUMENTED_KEYS:
            self.assertIn(key, result)
        self.assertIsInstance(result["probability"], float)
        self.assertIsInstance(result["block"], bool)
        self.assertEqual(result["model"], "logreg-charngram-v4")
        self.assertIsInstance(result["top_features"], list)
        for entry in result["top_features"]:
            self.assertEqual(len(entry), 2)
            name, contribution = entry
            self.assertIn(name, ml.FEATURE_NAMES)
            self.assertIsInstance(contribution, float)
        self.assertGreaterEqual(result["probability"], 0.0)
        self.assertLessEqual(result["probability"], 1.0)
        self.assertEqual(
            result["block"], result["probability"] >= 0.5
        )

    def test_never_raises_on_junk_input(self):
        """Junk must produce a well-formed verdict, whatever that verdict is.

        Note we deliberately do NOT assert ``block is False`` here: a fitted
        model is free to score a garbage string however it likes, and the
        contract that matters for the analyzer is "valid dict, never raises".
        """
        class Exploding:
            def __str__(self):
                raise ValueError("nope")

        junk = [
            None, "", "   ", b"bytes", bytearray(b"x"), memoryview(b"y"),
            0, 1.5, object(), Exploding(), [], {}, "\x00" * 100,
            "a" * 100_000, "http://", "://", "http://[::1]:999999/x",
            "javascript:alert(1)", "data:text/html,<script>",
            "https://" + "x" * 5000 + ".com", "\u202e evil",
            "http://user:pass@host@evil.tk/login",
        ]
        for value in junk:
            with self.subTest(value=repr(value)[:40]):
                result = ml.predict_url(value)
                self.assertIn("probability", result)
                self.assertIn("block", result)
                self.assertIn("model", result)
                self.assertIn("top_features", result)
                self.assertIsInstance(result["probability"], float)
                self.assertGreaterEqual(result["probability"], 0.0)
                self.assertLessEqual(result["probability"], 1.0)
                self.assertIsInstance(result["block"], bool)
                self.assertEqual(
                    result["block"], result["probability"] >= 0.5
                )

    def test_unfitted_scoring_is_not_used_when_the_model_fails(self):
        """If internals break, the verdict must be a benign, flagged dict."""
        import unittest.mock as mock

        with mock.patch.object(ml, "get_model", side_effect=RuntimeError("model gone")):
            result = ml.predict_url("https://www.pornhub.com/")
        self.assertEqual(result["probability"], 0.0)
        self.assertFalse(result["block"])
        self.assertEqual(result["top_features"], [])
        self.assertIn("error", result)

    def test_contribution_is_weight_times_feature(self):
        result = ml.predict_url("http://paypa1-secure.top/login")
        features = ml.extract_features("http://paypa1-secure.top/login")
        for name, contribution in result["top_features"]:
            index = ml.FEATURE_NAMES.index(name)
            expected = self.model._scaled_weights[index] * (
                features[index] - self.model.mean[index]
            )
            self.assertTrue(isclose(contribution, expected, abs_tol=1e-12))

    def test_ranks_adult_and_phishing_shapes_above_benign(self):
        network = "https://github.com/rust-lang/rust"
        benign = "https://example.com/blog/post-1"
        council = "https://essex.gov.uk/council-tax"
        adult = "https://www.pornhub.com/"
        adult_subdomain = "http://sex.example.com/"
        phishing = "http://paypa1.com/login"
        ip_lure = "http://192.0.2.10/login"

        scores = {
            url: ml.predict_url(url)["probability"]
            for url in (network, benign, council, adult, adult_subdomain, phishing, ip_lure)
        }
        for label, url in (
            ("known adult domain", adult),
            ("adult label subdomain", adult_subdomain),
            ("typosquat + credential path", phishing),
            ("IP literal + credential path", ip_lure),
        ):
            self.assertGreater(
                scores[url],
                scores[network],
                f"{label} ({url}) must outrank {network}",
            )
            self.assertGreater(
                scores[url],
                scores[benign],
                f"{label} ({url}) must outrank {benign}",
            )
            self.assertGreater(
                scores[url],
                scores[council],
                f"{label} ({url}) must outrank {council}",
            )
        self.assertTrue(ml.predict_url(phishing)["block"])
        self.assertTrue(ml.predict_url(ip_lure)["block"])
        self.assertFalse(ml.predict_url(network)["block"])
        self.assertFalse(ml.predict_url(benign)["block"])

    def test_near_miss_hosts_are_not_blocked(self):
        for url in (
            "https://essex.gov.uk/council-tax",
            "https://www.sussex.ac.uk/study/undergraduate",
            "https://sexed.example/curriculum",
            "https://github.com/rust-lang/rust",
            "https://www.paypal.com/us/smarthelp/article/how-do-i-reset-my-password-faq4444",
        ):
            with self.subTest(url=url):
                self.assertFalse(ml.predict_url(url)["block"])


class ImportHygieneTests(unittest.TestCase):
    """The module must import nothing outside the standard library."""

    def test_module_imports_only_the_standard_library(self):
        tree = ast.parse(_MODULE_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level:  # relative import -> local package, not stdlib
                    self.assertEqual(node.module or "", "endpoint")
                    continue
                if node.module:
                    imported.add(node.module.split(".")[0])
        self.assertTrue(imported, "expected to find at least one import")

        allowed_extra = {"warden"}  # WARDEN's own package
        stdlib = set(sys.stdlib_module_names)
        offenders = sorted(
            name
            for name in imported
            if name not in stdlib and name not in allowed_extra
        )
        self.assertEqual(offenders, [], f"non-stdlib imports: {offenders}")
        for name in sorted(allowed_extra & imported):
            spec = importlib.util.find_spec(name)
            self.assertIsNotNone(spec, f"{name} should be importable locally")

        # And the forbidden heavyweights really are absent.
        for banned in ("numpy", "sklearn", "scipy", "pandas", "requests", "torch"):
            self.assertNotIn(banned, imported)

    def test_module_does_not_open_a_network_socket(self):
        """No network/subprocess machinery is imported, by AST not by grep."""
        tree = ast.parse(_MODULE_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        for banned in ("socket", "urllib.request", "http.client", "subprocess", "asyncio"):
            with self.subTest(banned=banned):
                self.assertFalse(
                    any(
                        name == banned or name.startswith(banned + ".")
                        for name in imported
                    ),
                    f"{banned} must not be imported by the classifier",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
