"""Tests unitaires pour airflow3_log_masker."""

from __future__ import annotations

import io
import logging
import sys
import types
import unittest

import airflow3_log_masker as masker


class TestSecretObfuscator(unittest.TestCase):
    def setUp(self) -> None:
        self.obf = masker.SecretObfuscator()

    def test_key_value_plain_text(self) -> None:
        text = "Connexion DB: host=localhost user=admin password=SuperSecret123! port=5432"
        masked = self.obf.mask_string(text)
        self.assertNotIn("SuperSecret123!", masked)
        self.assertIn("password=***", masked)
        self.assertIn("user=admin", masked)
        self.assertIn("host=localhost", masked)

    def test_json_and_python_dict_repr(self) -> None:
        json_text = '{"user": "alice", "api_key": "ak_live_987654321", "client_secret": "cs_xyz"}'
        masked_json = self.obf.mask_string(json_text)
        self.assertNotIn("ak_live_987654321", masked_json)
        self.assertNotIn("cs_xyz", masked_json)
        self.assertIn('"user": "alice"', masked_json)

        repr_text = "Done. Returned value was: {'user': 'bob', 'password': 'my_password_42'}"
        masked_repr = self.obf.mask_string(repr_text)
        self.assertNotIn("my_password_42", masked_repr)
        self.assertIn("'password': '***'", masked_repr)
        self.assertIn("'user': 'bob'", masked_repr)

    def test_connection_uri(self) -> None:
        uri = "Connecting to postgresql://airflow:S3cr3tP@ss@db.prod.local:5432/airflow"
        # Cas classique sans @ dans le mot de passe
        uri_simple = "Connecting to postgresql://airflow:S3cr3tPass@db.prod.local:5432/airflow"
        masked = self.obf.mask_string(uri_simple)
        self.assertEqual(
            masked,
            "Connecting to postgresql://airflow:***@db.prod.local:5432/airflow",
        )
        # Vérification aussi pour https
        http_uri = "https://svc_user:my_token_99@api.example.com/v1"
        self.assertEqual(
            self.obf.mask_string(http_uri),
            "https://svc_user:***@api.example.com/v1",
        )
        _ = uri

    def test_bearer_and_authorization_header(self) -> None:
        header = "Headers: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def"
        masked = self.obf.mask_string(header)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", masked)
        self.assertIn("Bearer ***", masked)

    def test_pem_private_key(self) -> None:
        pem = (
            "Loaded key:\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEA1234567890\n"
            "-----END RSA PRIVATE KEY-----"
        )
        masked = self.obf.mask_string(pem)
        self.assertNotIn("MIIEpAIBAAKCAQEA1234567890", masked)
        self.assertIn("***", masked)

    def test_gitlab_tokens(self) -> None:
        tokens = [
            "glpat-a1B2c3D4e5F6g7H8i9J0",
            "glpat-a1B2c3D4e5F6.01.1234567890abcdef",
            "gldt-AbCdEf1234567890_xyz",
            "glrt-t1_AbCdEf1234567890xyz",
            "glrtr-AbCdEf1234567890xyz",
            "gljsrt-AbCdEf1234567890xyz",
            "glcbt-64_AbCdEf1234567890xyz",
            "gloas-AbCdEf1234567890abcdef1234",
            "glptt-0123456789abcdef0123456789abcdef",
            "glft-AbCdEf1234567890xyz",
            "glimt-AbCdEf1234567890xyz",
            "glagent-AbCdEf1234567890abcdef1234",
            "glsoat-AbCdEf1234567890xyz",
            "glwt-AbCdEf1234567890xyz",
            "GR1348941AbCdEf1234567890xyz1",
        ]
        for tok in tokens:
            with self.subTest(token=tok):
                # Token brut sans mot-clé autour
                self.assertEqual(
                    self.obf.mask_string(f"Appel API avec {tok}."),
                    "Appel API avec ***.",
                )

        # Headers GitLab et URL git clone
        self.assertEqual(
            self.obf.mask_string('curl -H "PRIVATE-TOKEN: glpat-a1B2c3D4e5F6g7H8i9J0" https://gitlab.com/api/v4/projects'),
            'curl -H "PRIVATE-TOKEN: ***" https://gitlab.com/api/v4/projects',
        )
        self.assertEqual(
            self.obf.mask_string("JOB-TOKEN: some_ci_job_token_value"),
            "JOB-TOKEN: ***",
        )
        self.assertEqual(
            self.obf.mask_string("git clone https://oauth2:glpat-a1B2c3D4e5F6g7H8i9J0@gitlab.example.com/grp/repo.git"),
            "git clone https://oauth2:***@gitlab.example.com/grp/repo.git",
        )
        # Non-régression sur ws-*
        self.assertEqual(
            self.obf.mask_string("workspace : ws-product-51ef9197-7ab5-415a-9d59-d0d0ae72c5ef"),
            "workspace : ws-product-51ef9197-7ab5-415a-9d59-d0d0ae72c5ef",
        )

    def test_all_sensitive_field_names(self) -> None:
        fields = (
            "access_token",
            "api_key",
            "apikey",
            "authorization",
            "passphrase",
            "passwd",
            "password",
            "private_key",
            "secret",
            "token",
            "keyfile_dict",
            "service_account",
            "pwd",
            "db_pass",
            "db_key",
            "auth_key",
            "service_key",
            "account_key",
        )
        # 1. En dict (redact)
        payload = {f: f"val_{f}_secret" for f in fields}
        redacted = self.obf.redact(payload)
        for f in fields:
            with self.subTest(mode="dict", field=f):
                self.assertEqual(redacted[f], "***")

        # 2. En chaîne JSON / repr
        for f in fields:
            with self.subTest(mode="json", field=f):
                masked = self.obf.mask_string(f'{{"{f}": "val_{f}_secret"}}')
                self.assertEqual(masked, f'{{"{f}": "***"}}')

        # 3. En texte brut clé=valeur (hors authorization géré en header Bearer/Basic)
        for f in fields:
            if f == "authorization":
                continue
            with self.subTest(mode="plain", field=f):
                masked = self.obf.mask_string(f"{f}=val_{f}_secret")
                self.assertEqual(masked, f"{f}=***")

    def test_registered_exact_secret(self) -> None:
        self.obf.register_secret("MyOpaqueValueWithoutKeyName")
        text = "Done. Returned value was: MyOpaqueValueWithoutKeyName"
        self.assertEqual(self.obf.mask_string(text), "Done. Returned value was: ***")

    def test_space_separated_password_and_prose(self) -> None:
        text = "ceci est un password dfsgdfgdfgdfgdf"
        self.assertEqual(self.obf.mask_string(text), "ceci est un password ***")

        # Ne pas masquer les phrases courantes sans valeur secrète
        self.assertEqual(
            self.obf.mask_string("The password is invalid"),
            "The password is invalid",
        )
        self.assertEqual(
            self.obf.mask_string("Le password est vide"),
            "Le password est vide",
        )

    def test_user_exact_returned_value_json_string(self) -> None:
        cases = [
            (
                'Done. Returned value was : '
                '{"message": "ceci est un password dfsgdfgdfgdfgdf", "db_password": "Ldsdfs!sdfsdf"}',
                '"db_password": "***"',
            ),
            (
                "Done. Returned value was: "
                "{'message': 'ceci est un password dfsgdfgdfgdfgdf', 'db_password': {'Ldsdfs!sdfsdf'}}",
                "'db_password': '***'",
            ),
            (
                "Done. Returned value was: "
                "{'message': 'ceci est un password dfsgdfgdfgdfgdf', 'db_password': ''Ldsdfs!sdfsdf\"}",
                "'db_password': '***'",
            ),
            (
                "Done. Returned value was: "
                "{'message': 'ceci est un password dfsgdfgdfgdfgdf', 'db_password': ['Ldsdfs!sdfsdf']}",
                "'db_password': '***'",
            ),
        ]
        for line, expected_fragment in cases:
            with self.subTest(line=line):
                masked = self.obf.mask_string(line)
                self.assertNotIn("dfsgdfgdfgdfgdf", masked)
                self.assertNotIn("Ldsdfs!sdfsdf", masked)
                self.assertIn("ceci est un password ***", masked)
                self.assertIn(expected_fragment, masked)

        # None / null conservé
        self.assertEqual(
            self.obf.mask_string("{'message': 'ok', 'db_password': None}"),
            "{'message': 'ok', 'db_password': None}",
        )

    def test_excluded_keys_and_values_workspace_and_ws(self) -> None:
        # 1. Exclusions par nom de clé (workspace, ws-*) dans dict et texte
        payload = {
            "workspace_token": "tok_visible_123",
            "ws-password": "ws_visible_456",
            "db_password": "real_secret_789",
        }
        redacted = self.obf.redact(payload)
        self.assertEqual(redacted["workspace_token"], "tok_visible_123")
        self.assertEqual(redacted["ws-password"], "ws_visible_456")
        self.assertEqual(redacted["db_password"], "***")

        # 2. Exclusions par nom de clé dans une chaîne formatée
        line = "{'workspace_token': 'tok_visible_123', 'ws-secret': 'ws_visible_456', 'db_password': 'real_secret_789'}"
        masked = self.obf.mask_string(line)
        self.assertIn("'workspace_token': 'tok_visible_123'", masked)
        self.assertIn("'ws-secret': 'ws_visible_456'", masked)
        self.assertIn("'db_password': '***'", masked)

        # 3. Exclusions par valeur (workspace ou commençant par ws-)
        for untouched in (
            "password=ws-prod-01",
            "password = ws-abc-123",
            "Mon secret : ws-abc-123",
            "Bearer ws-12345",
            "Authorization: Bearer ws-12345",
            "https://user:ws-12345@host/db",
            'db_password={"ws-12345"}',
            '{"db_password": {"ws-12345"}}',
            "password: {ws-abc-123}",
        ):
            with self.subTest(untouched=untouched):
                self.assertEqual(self.obf.mask_string(untouched), untouched)

        self.assertEqual(
            self.obf.mask_string("password=ws-prod-01 token=workspace secret=real_secret"),
            "password=ws-prod-01 token=workspace secret=***",
        )
        self.assertEqual(
            self.obf.mask_string("ceci est un password ws-12345 et password real_secret"),
            "ceci est un password ws-12345 et password ***",
        )
        self.assertEqual(
            self.obf.redact(
                {
                    "db_password": "ws-vault-ref",
                    "db_password_set": {"ws-vault-ref"},
                    "api_key": "workspace",
                    "token": "real_tok",
                }
            ),
            {
                "db_password": "ws-vault-ref",
                "db_password_set": {"ws-vault-ref"},
                "api_key": "workspace",
                "token": "***",
            },
        )

        # 4. Ajout dynamique d'une exclusion personnalisée
        self.obf.add_excluded_key_pattern(r"(?i)^env-")
        self.obf.add_excluded_value_pattern(r"(?i)^ref-")
        self.assertEqual(
            self.obf.mask_string("env-token=keep_me password=ref-999 secret=hide_me"),
            "env-token=keep_me password=ref-999 secret=***",
        )

    def test_mask_entire_return_value_option(self) -> None:
        obf_full = masker.SecretObfuscator(mask_entire_return_value=True)
        text = "Done. Returned value was : raw_unstructured_secret_value"
        self.assertEqual(obf_full.mask_string(text), "Done. Returned value was : ***")


class TestStdlibFilterAndReturnedValue(unittest.TestCase):
    def setUp(self) -> None:
        self.obf = masker.SecretObfuscator()
        self.stream = io.StringIO()
        self.handler = logging.StreamHandler(self.stream)
        self.handler.setFormatter(logging.Formatter("%(levelname)s - %(message)s"))
        self.handler.addFilter(masker.StdlibSecretMaskingFilter(self.obf))

        self.logger = logging.getLogger("test.airflow3.task")
        self.logger.handlers.clear()
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        self.logger.addHandler(self.handler)

    def test_logger_info_percent_formatting(self) -> None:
        # Cas piège : "password=%s" avec la valeur dans args
        self.logger.info("Auth attempt user=%s password=%s", "alice", "TopSecret999")
        out = self.stream.getvalue()
        self.assertNotIn("TopSecret999", out)
        self.assertIn("user=alice", out)
        self.assertIn("password=***", out)

    def test_done_returned_value_dict(self) -> None:
        payload = {"status": "ok", "db_password": "secret_db_value", "nested": {"token": "tok_12345"}}
        # Simule PythonOperator: self.log.info("Done. Returned value was: %s", return_value)
        self.logger.info("Done. Returned value was: %s", payload)
        out = self.stream.getvalue()
        self.assertNotIn("secret_db_value", out)
        self.assertNotIn("tok_12345", out)
        self.assertIn("'status': 'ok'", out)
        # Vérifie que le dict original de l'appelant n'a pas été muté
        self.assertEqual(payload["db_password"], "secret_db_value")
        self.assertEqual(payload["nested"]["token"], "tok_12345")

    def test_done_returned_value_custom_object(self) -> None:
        class Creds:
            def __str__(self) -> str:
                return "Creds(user=svc, secret_key=very_secret_key_val)"

        self.logger.info("Done. Returned value was: %s", Creds())
        out = self.stream.getvalue()
        self.assertNotIn("very_secret_key_val", out)
        self.assertIn("secret_key=***", out)


class TestStructlogAndAirflow3SdkHook(unittest.TestCase):
    def test_structlog_processor(self) -> None:
        obf = masker.SecretObfuscator()
        proc = masker.make_structlog_processor(obf)
        event_dict = {
            "event": "Done. Returned value was: {'password': 'p1', 'ok': True}",
            "api_token": "tok_secret_abc",
            "dag_id": "my_dag",
        }
        result = proc(None, "info", event_dict)
        self.assertNotIn("p1", result["event"])
        self.assertEqual(result["api_token"], "***")
        self.assertEqual(result["dag_id"], "my_dag")

    def test_child_logger_handler_added_after_install(self) -> None:
        """Simule PythonOperator (airflow.task...) dont le handler est ajouté après install()."""
        masker.install()
        stream = io.StringIO()
        new_handler = logging.StreamHandler(stream)
        new_handler.setFormatter(logging.Formatter("%(levelname)s - %(message)s"))

        child = logging.getLogger("airflow.task.operators.python.PythonOperator.test_late")
        child.handlers.clear()
        child.setLevel(logging.INFO)
        child.propagate = False
        child.addHandler(new_handler)

        toto = "Ldsdfs!sdfsdf"
        msg = {"message": "ceci est un password dfsgdfgdfgdfgdf", "db_password": toto}
        child.info("Done. Returned value was: %s", msg)

        out = stream.getvalue()
        self.assertNotIn("dfsgdfgdfgdfgdf", out)
        self.assertNotIn("Ldsdfs!sdfsdf", out)
        self.assertIn("ceci est un password ***", out)
        self.assertIn("'db_password': '***'", out)
        # Vérifie l'absence de mutation de l'objet retourné (XCom intact)
        self.assertEqual(msg["db_password"], toto)

    def test_airflow_sdk_configure_logging_hook(self) -> None:
        # Simule le module airflow.sdk.log
        fake_airflow = types.ModuleType("airflow")
        fake_sdk = types.ModuleType("airflow.sdk")
        fake_sdk_log = types.ModuleType("airflow.sdk.log")

        root_logger = logging.getLogger()
        orig_handlers = list(root_logger.handlers)
        orig_filters = list(root_logger.filters)

        created_handler = logging.StreamHandler(io.StringIO())

        def fake_configure_logging(*args, **kwargs):
            # Simule un reset des handlers comme le fait Task SDK
            root_logger.handlers.clear()
            root_logger.addHandler(created_handler)

        fake_sdk_log.configure_logging = fake_configure_logging  # type: ignore[attr-defined]
        fake_sdk.log = fake_sdk_log  # type: ignore[attr-defined]
        fake_airflow.sdk = fake_sdk  # type: ignore[attr-defined]

        saved_modules = {
            name: sys.modules.get(name)
            for name in ("airflow", "airflow.sdk", "airflow.sdk.log")
        }
        try:
            sys.modules["airflow"] = fake_airflow
            sys.modules["airflow.sdk"] = fake_sdk
            sys.modules["airflow.sdk.log"] = fake_sdk_log

            masker.install()
            # Simule le démarrage d'une tâche Airflow 3 qui rappelle configure_logging()
            fake_sdk_log.configure_logging()

            has_mask_filter = any(
                isinstance(f, masker.StdlibSecretMaskingFilter)
                for f in created_handler.filters
            )
            self.assertTrue(has_mask_filter)

            # Vérifie l'idempotence (pas de duplication du filtre)
            masker.install()
            fake_sdk_log.configure_logging()
            count = sum(
                1
                for f in created_handler.filters
                if isinstance(f, masker.StdlibSecretMaskingFilter)
            )
            self.assertEqual(count, 1)
        finally:
            root_logger.handlers[:] = orig_handlers
            root_logger.filters[:] = orig_filters
            for name, mod in saved_modules.items():
                if mod is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = mod


if __name__ == "__main__":
    unittest.main()
