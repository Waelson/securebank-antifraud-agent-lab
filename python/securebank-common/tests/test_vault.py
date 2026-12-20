from securebank_common.vault import VaultClient


class FakeAppRole:
    def __init__(self):
        self.calls = []

    def login(self, role_id, secret_id):
        self.calls.append((role_id, secret_id))


def test_login_le_role_e_secret_dos_arquivos(tmp_path):
    (tmp_path / "role_id").write_text("r-123\n")
    (tmp_path / "secret_id").write_text("s-456\n")
    vc = VaultClient(addr="http://vault:8200", approle_dir=str(tmp_path))
    fake = FakeAppRole()
    vc._client.auth.approle = fake  # type: ignore[attr-defined]
    vc.login(retries=1)
    assert fake.calls == [("r-123", "s-456")]
