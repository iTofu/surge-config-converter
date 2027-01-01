"""Tests for Surge v5+ → v4 configuration converter."""

import re
import textwrap
from unittest.mock import patch

import pytest

from converter import (
    ConversionStats,
    _split_top_level_commas,
    comment_line,
    compute_sections,
    convert_content,
    convert_file,
    extract_proxy_type,
    extract_rule_policy,
    format_proxy_group_line,
    has_effective_members,
    make_v4_filename,
    parse_proxy_group_line,
    ProxyGroupLine,
    remove_proxy_params,
    unquote,
)


# --- Helpers ---

@pytest.fixture(autouse=True)
def _isolated_config_home(tmp_path_factory, monkeypatch):
    """Keep main() away from the real default snell legacy override file."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("xdg")))


def convert(text, base_dir="/tmp", stats=None, processed_files=None, filename=""):
    """Shorthand for convert_content with defaults."""
    if stats is None:
        stats = ConversionStats()
    if processed_files is None:
        processed_files = {}
    return convert_content(textwrap.dedent(text).strip(), base_dir, stats, processed_files, filename=filename)


# --- T1: Proxy protocol commenting ---

class TestProxyProtocolCommenting:
    def test_hysteria2_commented(self):
        result = convert("""
            [Proxy]
            US-HY2 = hysteria2, 1.2.3.4, 443, password=pwd, download-bandwidth=100
        """)
        assert "# [V5+] US-HY2 = hysteria2" in result

    def test_hy2_shorthand_commented(self):
        result = convert("""
            [Proxy]
            US-HY2 = hy2, 1.2.3.4, 443, password=pwd
        """)
        assert "# [V5+] US-HY2 = hy2" in result

    def test_anytls_commented(self):
        result = convert("""
            [Proxy]
            JP-ANYTLS = anytls, 5.6.7.8, 443, password=pwd
        """)
        assert "# [V5+] JP-ANYTLS = anytls" in result

    def test_tuic_commented(self):
        result = convert("""
            [Proxy]
            SG-TUIC = tuic, 9.10.11.12, 443, token=pwd, alpn=h3
        """)
        assert "# [V5+] SG-TUIC = tuic" in result

    def test_trust_tunnel_commented(self):
        result = convert("""
            [Proxy]
            US-TT = trust-tunnel, 1.2.3.4, 443, password=pwd
        """)
        assert "# [V5+] US-TT = trust-tunnel" in result

    def test_supported_protocols_unchanged(self):
        input_text = textwrap.dedent("""
            [Proxy]
            US-SNELL = snell, 1.2.3.4, 8000, psk=password, version=4
            HK-TROJAN = trojan, 1.2.3.4, 443, password=pwd
            JP-SS = ss, 1.2.3.4, 8000, encrypt-method=chacha20-ietf-poly1305, password=pwd
            US-VMESS = vmess, 1.2.3.4, 8000, username=uuid-here
        """).strip()
        result = convert(input_text)
        # None should be commented
        for line in result.splitlines():
            if line.startswith("["):
                continue
            assert not line.startswith("# [V5+]"), f"Should not be commented: {line}"

    def test_mixed_protocols(self):
        result = convert("""
            [Proxy]
            US-HY2 = hysteria2, 1.2.3.4, 443, password=pwd, download-bandwidth=100
            US-SNELL = snell, 1.2.3.4, 8000, psk=password, version=4
            JP-ANYTLS = anytls, 5.6.7.8, 443, password=pwd
            SG-TUIC = tuic, 9.10.11.12, 443, token=pwd, alpn=h3
            HK-TROJAN = trojan, 1.2.3.4, 443, password=pwd
        """)
        lines = result.splitlines()
        assert lines[1].startswith("# [V5+]")  # hysteria2
        assert not lines[2].startswith("# [V5+]")  # snell
        assert lines[3].startswith("# [V5+]")  # anytls
        assert lines[4].startswith("# [V5+]")  # tuic
        assert not lines[5].startswith("# [V5+]")  # trojan


# --- T2: Snell version=5 → version=4 ---

class TestSnellVersion:
    def test_version5_to_4(self):
        result = convert("""
            [Proxy]
            US-SNELL = snell, x.com, 27443, psk=xxx, version=5, tfo=true
        """)
        assert "version=4" in result
        assert "version=5" not in result

    def test_version4_unchanged(self):
        result = convert("""
            [Proxy]
            US-SNELL = snell, x.com, 27443, psk=xxx, version=4, tfo=true
        """)
        assert "version=4" in result

    def test_stats_counted(self):
        stats = ConversionStats()
        convert("""
            [Proxy]
            S1 = snell, x.com, 1, psk=a, version=5
            S2 = snell, y.com, 2, psk=b, version=5
        """, stats=stats)
        assert stats.params_modified == 2


# --- T3: shadow-tls-version=3 → 2 ---

class TestShadowTls:
    def test_version3_to_2(self):
        result = convert("""
            [Proxy]
            US-SS = ss, 1.2.3.4, 8000, encrypt-method=aes-256-gcm, password=pwd, shadow-tls-version=3, shadow-tls-password=stpwd
        """)
        assert "shadow-tls-version=2" in result
        assert "shadow-tls-version=3" not in result
        assert "shadow-tls-password=stpwd" in result


# --- T4: Remove port-hopping / ecn parameters ---

class TestRemoveV5Params:
    def test_port_hopping_removed_on_supported_proxy(self):
        """For a v4-supported proxy type, v5+ only params should be stripped."""
        stats = ConversionStats()
        result = convert("""
            [Proxy]
            SS1 = ss, 1.2.3.4, 8000, encrypt-method=aes-256-gcm, password=pwd, port-hopping="5000-6000", port-hopping-interval=30
        """, stats=stats)
        assert "port-hopping" not in result
        assert "SS1 = ss" in result

    def test_ecn_removed_on_supported_proxy(self):
        stats = ConversionStats()
        result = convert("""
            [Proxy]
            SNELL1 = snell, 1.2.3.4, 8000, psk=pwd, version=4, ecn=true
        """, stats=stats)
        assert "ecn=" not in result
        assert "SNELL1 = snell" in result

    def test_v5plus_proxy_with_v5plus_params_just_commented(self):
        """v5+ only proxy types are fully commented, params don't matter."""
        result = convert("""
            [Proxy]
            HY2 = hysteria2, 1.2.3.4, 443, password=pwd, port-hopping="5000-6000", ecn=true
        """)
        assert result.splitlines()[1].startswith("# [V5+]")


# --- T5: smart → url-test ---

class TestSmartToUrlTest:
    def test_smart_replaced(self):
        result = convert("""
            [Proxy Group]
            Auto = smart, policy-path=proxies.conf, interval=300
        """)
        assert "= url-test," in result
        assert "smart" not in result

    def test_select_unchanged(self):
        result = convert("""
            [Proxy Group]
            Manual = select, DIRECT, Proxy
        """)
        assert "= select," in result

    def test_multiple_smart_groups(self):
        result = convert("""
            [Proxy Group]
            Auto = smart, include-all-proxies=1, interval=300
            Region-HK = smart, include-all-proxies=1, policy-regex-filter=(HK|Hong Kong), hidden=true
        """)
        assert result.count("url-test") == 2
        assert "smart" not in result


# --- T6: v5+ only rule types ---

class TestV5OnlyRules:
    def test_hostname_type_commented(self):
        result = convert("""
            [Rule]
            HOSTNAME-TYPE,IPv4,Proxy
        """)
        assert "# [V5+] HOSTNAME-TYPE" in result

    def test_domain_wildcard_commented(self):
        result = convert("""
            [Rule]
            DOMAIN-WILDCARD,*.test?.com,Proxy
        """)
        assert "# [V5+] DOMAIN-WILDCARD" in result

    def test_supported_rules_unchanged(self):
        result = convert("""
            [Rule]
            DOMAIN-SUFFIX,example.com,DIRECT
            GEOIP,CN,DIRECT
            FINAL,Proxy,dns-failed
        """)
        for line in result.splitlines():
            if line.startswith("["):
                continue
            assert not line.startswith("# [V5+]")

    def test_mixed_rules(self):
        result = convert("""
            [Rule]
            DOMAIN-SUFFIX,example.com,DIRECT
            HOSTNAME-TYPE,IPv4,Proxy
            DOMAIN-WILDCARD,*.test?.com,Proxy
            GEOIP,CN,DIRECT
        """)
        lines = result.splitlines()
        assert not lines[1].startswith("# [V5+]")  # DOMAIN-SUFFIX
        assert lines[2].startswith("# [V5+]")  # HOSTNAME-TYPE
        assert lines[3].startswith("# [V5+]")  # DOMAIN-WILDCARD
        assert not lines[4].startswith("# [V5+]")  # GEOIP


# --- T7: [General] v5+ only parameters ---

class TestGeneralParams:
    def test_udp_priority_commented(self):
        result = convert("""
            [General]
            loglevel = notify
            udp-priority = true
            dns-server = 119.29.29.29
        """)
        assert "# [V5+] udp-priority = true" in result
        assert "loglevel = notify" in result
        assert "dns-server = 119.29.29.29" in result

    def test_block_quic_commented(self):
        result = convert("""
            [General]
            block-quic = all-proxy
        """)
        assert "# [V5+] block-quic = all-proxy" in result

    def test_supported_params_unchanged(self):
        result = convert("""
            [General]
            loglevel = notify
            dns-server = 119.29.29.29
            skip-proxy = localhost
        """)
        for line in result.splitlines():
            if line.startswith("[") or not line.strip():
                continue
            assert not line.startswith("# [V5+]")


# --- T8: [Port Forwarding] / [Body Rewrite] full section commenting ---

class TestV5OnlySections:
    def test_port_forwarding_commented(self):
        result = convert("""
            [Rule]
            FINAL,Proxy

            [Port Forwarding]
            0.0.0.0:6841 localhost:3306 policy=SQL-Proxy
            0.0.0.0:8080 localhost:80

            [MITM]
            hostname = *.example.com
        """)
        lines = result.splitlines()
        # Find Port Forwarding section
        pf_idx = next(i for i, l in enumerate(lines) if "Port Forwarding" in l)
        assert lines[pf_idx] == "# [V5+] [Port Forwarding]"
        assert lines[pf_idx + 1].startswith("# [V5+]")
        assert lines[pf_idx + 2].startswith("# [V5+]")
        # MITM section should not be commented
        mitm_idx = next(i for i, l in enumerate(lines) if "MITM" in l)
        assert lines[mitm_idx] == "[MITM]"
        assert "hostname = *.example.com" in result

    def test_body_rewrite_commented(self):
        result = convert("""
            [Body Rewrite]
            http-response ^https://api.example.com jq '.data'
        """)
        assert "# [V5+] [Body Rewrite]" in result
        assert "# [V5+] http-response" in result

    def test_empty_lines_in_v5plus_section_preserved(self):
        result = convert("""
            [Port Forwarding]
            line1

            line2
        """)
        lines = result.splitlines()
        assert lines[0] == "# [V5+] [Port Forwarding]"
        assert lines[1] == "# [V5+] line1"
        assert lines[2] == ""  # empty line not commented
        assert lines[3] == "# [V5+] line2"


# --- T9: #!include path update + recursive conversion ---

class TestIncludeDirective:
    def test_include_paths_updated(self, tmp_path):
        # Create referenced files
        proxies = tmp_path / "proxies.conf"
        proxies.write_text(
            "HY2-US = hysteria2, 1.2.3.4, 443, password=pwd\n"
            "SNELL-JP = snell, 5.6.7.8, 8000, psk=xxx, version=5\n"
            "TROJAN-HK = trojan, 9.10.11.12, 443, password=pwd\n"
        )
        extra = tmp_path / "extra.dconf"
        extra.write_text("SS1 = ss, 1.2.3.4, 8000, encrypt-method=aes-256-gcm, password=pwd\n")

        # Create main file
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include proxies.conf, extra.dconf\n")

        stats = ConversionStats()
        processed = {str(main): None}
        output = convert_file(str(main), stats, processed)

        # Check main output
        main_v4 = tmp_path / "v4" / "main-v4.conf"
        assert main_v4.exists()
        content = main_v4.read_text()
        # extra.dconf needs no conversion but is still copied: v4/ is self-contained
        assert "#!include proxies-v4.conf, extra-v4.dconf" in content
        assert (tmp_path / "v4" / "extra-v4.dconf").exists()

        # Check proxies-v4.conf (has v5+ content)
        proxies_v4 = tmp_path / "v4" / "proxies-v4.conf"
        assert proxies_v4.exists()
        p_content = proxies_v4.read_text()
        assert "# [V5+] HY2-US = hysteria2" in p_content
        assert "version=4" in p_content
        assert "version=5" not in p_content
        assert "TROJAN-HK = trojan" in p_content

        # extra.dconf is pure v4: its copy is verbatim
        assert (tmp_path / "v4" / "extra-v4.dconf").read_text() == extra.read_text()

    def test_include_extra_spaces_no_false_positive(self, tmp_path):
        """#!include 行有多余空格时不应误判为内容变化"""
        sub = tmp_path / "sub.conf"
        sub.write_text("T1 = trojan, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include   sub.conf\n")  # 3个空格

        stats = ConversionStats()
        processed = {str(main): None}
        result = convert_file(str(main), stats, processed)

        assert result is None
        assert not (tmp_path / "v4" / "main-v4.conf").exists()

    def test_include_with_nonexistent_file(self, tmp_path):
        """References to nonexistent files keep original path."""
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include missing.conf\n")

        stats = ConversionStats()
        processed = {str(main): None}
        result = convert_file(str(main), stats, processed)

        # No changes needed (nonexistent file keeps original reference)
        assert result is None


# --- T10: policy-path local path update (skip HTTP URLs) ---

class TestPolicyPath:
    def test_local_path_updated_when_changed(self, tmp_path):
        local_proxies = tmp_path / "local-proxies.conf"
        local_proxies.write_text("HY2 = hysteria2, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Proxy = select, policy-path=local-proxies.conf\n"
        )

        stats = ConversionStats()
        processed = {str(main): None}
        convert_file(str(main), stats, processed)

        content = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=local-proxies-v4.conf" in content
        assert (tmp_path / "v4" / "local-proxies-v4.conf").exists()

    def test_local_path_unchanged_when_no_changes(self, tmp_path):
        local_proxies = tmp_path / "local-proxies.conf"
        local_proxies.write_text("T1 = trojan, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Proxy = select, policy-path=local-proxies.conf\n"
        )

        stats = ConversionStats()
        processed = {str(main): None}
        result = convert_file(str(main), stats, processed)

        # No changes needed anywhere
        assert result is None
        assert not (tmp_path / "v4" / "local-proxies-v4.conf").exists()

    def test_http_url_unchanged(self):
        result = convert("""
            [Proxy Group]
            Auto = smart, policy-path=https://sub.example.com/surge.conf, interval=300
        """)
        assert "policy-path=https://sub.example.com/surge.conf" in result
        assert "url-test" in result  # smart should still be converted

    def test_mixed_local_and_http(self, tmp_path):
        local = tmp_path / "profile.dconf"
        local.write_text("S1 = snell, 1.2.3.4, 8000, psk=x, version=4\n")

        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Proxy = select, policy-path=profile.dconf\n"
            "Auto = smart, policy-path=https://sub.example.com/surge.conf, interval=300\n"
        )

        stats = ConversionStats()
        processed = {str(main): None}
        convert_file(str(main), stats, processed)

        content = (tmp_path / "v4" / "main-v4.conf").read_text()
        # profile.dconf is pure v4 but still copied: v4/ is self-contained
        assert "policy-path=profile-v4.dconf" in content
        assert (tmp_path / "v4" / "profile-v4.dconf").exists()
        assert "policy-path=https://sub.example.com/surge.conf" in content

    def test_multiple_policy_path_refs_to_same_file_all_rewritten(self, tmp_path):
        """Regression: the same sub-file referenced by BOTH an #!include and
        multiple policy-path options must have ALL references rewritten to -v4,
        not just the first encounter."""
        sub = tmp_path / "work.dconf"
        sub.write_text(
            "[Proxy]\nSNELL = snell, 1.2.3.4, 8000, psk=pwd, version=5\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include work.dconf\n"
            "\n"
            "[Proxy Group]\n"
            "G1 = select, policy-path=work.dconf\n"
            "G2 = select, policy-path=work.dconf\n"
            "G3 = select, policy-path=work.dconf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include work-v4.dconf" in out
        # All three references must be rewritten, not just the first
        assert out.count("policy-path=work-v4.dconf") == 3
        assert "policy-path=work.dconf" not in out


# --- T11: Output file conflict backup ---

class TestBackup:
    def test_existing_output_backed_up(self, tmp_path):
        main = tmp_path / "output.conf"
        main.write_text("[General]\nudp-priority = true\n")

        # Create existing output in v4/ subdirectory
        (tmp_path / "v4").mkdir()
        existing = tmp_path / "v4" / "output-v4.conf"
        existing.write_text("old content")

        stats = ConversionStats()
        processed = {str(main): None}
        convert_file(str(main), stats, processed)

        # New file should exist
        assert existing.exists()
        assert existing.read_text() != "old content"

        # Backup file should exist (in v4/ alongside the output)
        backup = tmp_path / "v4" / "output-v4-deprecated.conf"
        assert backup.exists()
        assert backup.read_text() == "old content"

    def test_deprecated_files_tracked_in_stats(self, tmp_path):
        """backup_if_exists 产生的文件应记录到 stats.deprecated_files"""
        main = tmp_path / "output.conf"
        main.write_text("[General]\nudp-priority = true\n")

        (tmp_path / "v4").mkdir()
        existing = tmp_path / "v4" / "output-v4.conf"
        existing.write_text("old content")

        stats = ConversionStats()
        processed = {str(main): None}
        convert_file(str(main), stats, processed)

        assert len(stats.deprecated_files) == 1
        assert str(tmp_path / "v4" / "output-v4-deprecated.conf") in stats.deprecated_files

    def test_no_backup_when_no_conflict(self, tmp_path):
        main = tmp_path / "output.conf"
        main.write_text("[General]\nudp-priority = true\n")

        stats = ConversionStats()
        processed = {str(main): None}
        convert_file(str(main), stats, processed)

        assert not (tmp_path / "v4" / "output-v4-deprecated.conf").exists()

    def test_second_run_skips_when_content_matches(self, tmp_path):
        main = tmp_path / "output.conf"
        main.write_text("[General]\nudp-priority = true\n")

        # First run: create output-v4.conf from stale content
        (tmp_path / "v4").mkdir()
        existing = tmp_path / "v4" / "output-v4.conf"
        existing.write_text("first content")
        convert_file(str(main), ConversionStats(), {str(main): None})

        # First run backed up "first content" to deprecated
        backup = tmp_path / "v4" / "output-v4-deprecated.conf"
        assert backup.exists()
        assert backup.read_text() == "first content"

        # Second run: -v4 content matches, should skip entirely
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert len(stats.files_processed) == 0
        assert len(stats.deprecated_files) == 0


# --- T11b: Skip unchanged sub-files ---

class TestSkipUnchangedSubfile:
    def test_pure_v4_subfile_skipped(self, tmp_path):
        """Sub-file with no v5+ content → no -v4 copy, no output at all."""
        proxies = tmp_path / "proxies.conf"
        proxies.write_text("T1 = trojan, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include proxies.conf\n")

        stats = ConversionStats()
        processed = {str(main): None}
        result = convert_file(str(main), stats, processed)

        # Nothing needs conversion anywhere
        assert result is None
        assert not (tmp_path / "v4" / "proxies-v4.conf").exists()
        assert not (tmp_path / "v4" / "main-v4.conf").exists()

    def test_mixed_subfiles(self, tmp_path):
        """Once anything emits, every reachable sub-file gets a -v4 copy —
        v4/ must be self-contained, a bare `pure.conf` would dangle there."""
        pure_v4 = tmp_path / "pure.conf"
        pure_v4.write_text("T1 = trojan, 1.2.3.4, 443, password=pwd\n")

        needs_conv = tmp_path / "needs-conv.conf"
        needs_conv.write_text("HY2 = hysteria2, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include pure.conf, needs-conv.conf\n")

        stats = ConversionStats()
        processed = {str(main): None}
        convert_file(str(main), stats, processed)

        assert (tmp_path / "v4" / "needs-conv-v4.conf").exists()
        assert (tmp_path / "v4" / "pure-v4.conf").read_text() == pure_v4.read_text()
        content = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include pure-v4.conf, needs-conv-v4.conf" in content

    def test_clean_policy_path_subfile_copied_when_tree_emits(self, tmp_path):
        """policy-path to a v4-clean file from a converted root → copied and
        the reference rewritten, never left pointing at a missing v4/ file."""
        res = tmp_path / "res.dconf"
        res.write_text("[Proxy]\nR1 = http, 1.2.3.4, 18080, username=u, password=p\n")

        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Auto = smart, R1\n"
            "Res = select, policy-path=res.dconf\n"
        )

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})

        assert (tmp_path / "v4" / "res-v4.dconf").read_text() == res.read_text()
        content = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=res-v4.dconf" in content
        assert "policy-path=res.dconf" not in content

    def test_every_local_reference_resolves_inside_v4(self, tmp_path):
        """Invariant: each local include / policy-path in any emitted file
        names a file that exists in v4/."""
        (tmp_path / "a.dconf").write_text("[Proxy]\nA = trojan, 1.1.1.1, 443, password=x\n")
        (tmp_path / "b.dconf").write_text("[Proxy]\nB = hysteria2, 2.2.2.2, 443, password=x\n")
        (tmp_path / "c.conf").write_text("[Proxy]\n#!include a.dconf\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n#!include c.conf, b.dconf\n"
            "[Proxy Group]\nG = select, policy-path=a.dconf\n"
        )

        convert_file(str(main), ConversionStats(), {str(main): None})

        v4 = tmp_path / "v4"
        for out in v4.iterdir():
            for line in out.read_text().splitlines():
                refs = []
                if line.startswith("#!include"):
                    refs = [e.strip() for e in line[len("#!include"):].split(",")]
                refs += re.findall(r"policy-path=([^,\s]+)", line)
                for ref in refs:
                    assert (v4 / ref).exists(), f"{out.name}: {ref} missing in v4/"

    def test_clean_managed_subfile_abandoned_not_dangling(self, tmp_path):
        """A managed sub-file must not be copied (Surge's refresh would
        overwrite the copy), so when the tree emits it is abandoned and its
        reference stripped instead of left dangling."""
        (tmp_path / "sub.conf").write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=43200\n"
            "[Proxy]\nHK = trojan, 5.6.7.8, 443, password=pwd\n"
        )
        (tmp_path / "own.conf").write_text("OWN = hysteria2, 1.2.3.4, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include sub.conf, own.conf\n")

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})

        assert str(tmp_path / "sub.conf") in stats.abandoned_files
        assert not (tmp_path / "v4" / "sub-v4.conf").exists()
        content = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include own-v4.conf" in content
        assert "sub.conf" not in content

    def test_policy_path_subfile_skipped(self, tmp_path):
        """policy-path sub-file with no changes → keep original reference."""
        local = tmp_path / "profile.dconf"
        local.write_text("S1 = snell, 1.2.3.4, 8000, psk=x, version=4\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy Group]\nProxy = select, policy-path=profile.dconf\n")

        stats = ConversionStats()
        processed = {str(main): None}
        result = convert_file(str(main), stats, processed)

        assert result is None
        assert not (tmp_path / "v4" / "profile-v4.dconf").exists()

    def test_main_file_pure_v4_returns_none(self, tmp_path):
        """Entry file with no v5+ content → no output file, returns None."""
        main = tmp_path / "main.conf"
        main.write_text("[General]\nloglevel = notify\n")

        stats = ConversionStats()
        processed = {str(main): None}
        result = convert_file(str(main), stats, processed)

        assert result is None
        assert not (tmp_path / "v4" / "main-v4.conf").exists()


# --- T12: Already-commented lines not double-processed ---

class TestAlreadyCommented:
    def test_commented_line_unchanged(self):
        result = convert("""
            [Proxy]
            # HY2-OLD = hysteria2, 1.2.3.4, 443, password=pwd
            SNELL-US = snell, 1.2.3.4, 8000, psk=xxx, version=4
        """)
        lines = result.splitlines()
        assert lines[1] == "# HY2-OLD = hysteria2, 1.2.3.4, 443, password=pwd"
        assert not lines[1].startswith("# [V5+]")

    def test_commented_rule_unchanged(self):
        result = convert("""
            [Rule]
            # HOSTNAME-TYPE,IPv4,Proxy
            DOMAIN-SUFFIX,example.com,DIRECT
        """)
        assert "# HOSTNAME-TYPE" in result
        assert "# [V5+]" not in result


# --- T13: No-op for pure v4 config ---

class TestNoOp:
    def test_pure_v4_config_unchanged(self):
        input_text = textwrap.dedent("""
            [General]
            loglevel = notify
            dns-server = 119.29.29.29

            [Proxy]
            HK-TROJAN = trojan, 1.2.3.4, 443, password=pwd
            US-SS = ss, 5.6.7.8, 8000, encrypt-method=chacha20-ietf-poly1305, password=pwd

            [Proxy Group]
            Proxy = select, HK-TROJAN, US-SS
            Auto = url-test, HK-TROJAN, US-SS, interval=300

            [Rule]
            DOMAIN-SUFFIX,example.com,DIRECT
            GEOIP,CN,DIRECT
            FINAL,Proxy
        """).strip()
        stats = ConversionStats()
        result = convert(input_text, stats=stats)
        assert result == input_text
        assert stats.lines_commented == 0
        assert stats.params_modified == 0


# --- T14: Conversion summary ---

class TestConversionSummary:
    def test_stats_tracking(self):
        stats = ConversionStats()
        convert("""
            [General]
            udp-priority = true
            block-quic = all

            [Proxy]
            HY2 = hysteria2, 1.2.3.4, 443, password=pwd
            SNELL = snell, 1.2.3.4, 8000, psk=pwd, version=5
            ANYTLS = anytls, 5.6.7.8, 443, password=pwd

            [Proxy Group]
            Auto = smart, interval=300

            [Rule]
            HOSTNAME-TYPE,IPv4,Proxy
            DOMAIN-WILDCARD,*.test.com,DIRECT
        """, stats=stats)
        # Commented: udp-priority, block-quic, HY2, ANYTLS, HOSTNAME-TYPE, DOMAIN-WILDCARD = 6
        assert stats.lines_commented == 6
        # Modified: version=5→4, smart→url-test = 2
        assert stats.params_modified == 2


# --- Utility function tests ---

class TestMakeV4Filename:
    def test_conf(self):
        assert make_v4_filename("/path/to/profile.conf") == "/path/to/v4/profile-v4.conf"

    def test_dconf(self):
        assert make_v4_filename("/path/to/own-vps.dconf") == "/path/to/v4/own-vps-v4.dconf"

    def test_relative(self):
        assert make_v4_filename("proxies.conf") == "v4/proxies-v4.conf"


class TestMakeV4Relname:
    def test_bare_filename(self):
        from converter import make_v4_relname
        assert make_v4_relname("work-vps.dconf") == "work-vps-v4.dconf"

    def test_strips_directory(self):
        from converter import make_v4_relname
        assert make_v4_relname("subdir/file.conf") == "file-v4.conf"

    def test_absolute_path(self):
        from converter import make_v4_relname
        assert make_v4_relname("/abs/path/profile.conf") == "profile-v4.conf"


class TestExtractProxyType:
    def test_standard(self):
        assert extract_proxy_type("US-HY2 = hysteria2, 1.2.3.4, 443") == "hysteria2"

    def test_with_emoji(self):
        assert extract_proxy_type("🇺🇸 US = snell, x.com, 443, psk=x, version=4") == "snell"

    def test_commented(self):
        # Commented lines should not match
        assert extract_proxy_type("# US = hysteria2, 1.2.3.4, 443") is None

    def test_no_equals(self):
        assert extract_proxy_type("some random line") is None


class TestCommentLine:
    def test_basic(self):
        assert comment_line("some line") == "# [V5+] some line"


class TestRemoveProxyParams:
    def test_remove_single(self):
        line = "X = ss, 1.2.3.4, 8000, password=pwd, ecn=true"
        result, removed = remove_proxy_params(line, {"ecn"})
        assert "ecn" not in result
        assert removed == ["ecn"]

    def test_remove_multiple(self):
        line = 'X = tuic, 1.2.3.4, 443, token=pwd, port-hopping="5000-6000", port-hopping-interval=30, ecn=true'
        result, removed = remove_proxy_params(line, {"port-hopping", "port-hopping-interval", "ecn"})
        assert "port-hopping" not in result
        assert "ecn" not in result
        assert len(removed) == 3

    def test_no_match(self):
        line = "X = ss, 1.2.3.4, 8000, password=pwd"
        result, removed = remove_proxy_params(line, {"ecn"})
        assert result == line
        assert removed == []


# --- T15: Change output ---

class TestChangeOutput:
    def test_changes_recorded(self):
        stats = ConversionStats()
        convert("""
            [General]
            udp-priority = true

            [Proxy]
            HY2 = hysteria2, 1.2.3.4, 443, password=pwd
            SNELL = snell, 1.2.3.4, 8000, psk=pwd, version=5

            [Proxy Group]
            Auto = smart, interval=300
        """, stats=stats, filename="test.conf")
        assert len(stats.changes) == 4
        fn, ln, sec, act, det = stats.changes[0]
        assert fn == "test.conf" and ln == 2 and "udp-priority" in det
        assert stats.changes[1][4] == "HY2 (hysteria2)"
        assert stats.changes[2][3] == "version=5 → version=4"
        assert stats.changes[3][3] == "smart → url-test"

    def test_v5plus_section_recorded(self):
        stats = ConversionStats()
        convert("""
            [Port Forwarding]
            0.0.0.0:6841 localhost:3306
        """, stats=stats, filename="test.conf")
        assert len(stats.changes) == 1
        fn, ln, sec, act, det = stats.changes[0]
        assert fn == "test.conf" and act == "注释段" and "[Port Forwarding]" in det

    def test_rule_comment_recorded(self):
        stats = ConversionStats()
        convert("""
            [Rule]
            HOSTNAME-TYPE,IPv4,Proxy
        """, stats=stats, filename="test.conf")
        assert len(stats.changes) == 1
        fn, ln, sec, act, det = stats.changes[0]
        assert act == "注释" and "HOSTNAME-TYPE,IPv4,Proxy" in det

    def test_remove_param_recorded(self):
        stats = ConversionStats()
        convert("""
            [Proxy]
            SNELL1 = snell, 1.2.3.4, 8000, psk=pwd, version=4, ecn=true
        """, stats=stats, filename="test.conf")
        assert len(stats.changes) == 1
        fn, ln, sec, act, det = stats.changes[0]
        assert act == "移除参数" and "ecn" in det and "SNELL1" in det


# --- T16: Skip unchanged -v4 files ---

class TestSkipUnchangedV4:
    def test_skip_when_v4_content_matches(self, tmp_path):
        """Second run should skip when -v4 already has correct content."""
        main = tmp_path / "output.conf"
        main.write_text("[General]\nudp-priority = true\n")

        # First run: creates output-v4.conf
        stats1 = ConversionStats()
        convert_file(str(main), stats1, {str(main): None})
        v4 = tmp_path / "v4" / "output-v4.conf"
        assert v4.exists()
        first_content = v4.read_text()

        # Second run: should skip, no deprecated file
        stats2 = ConversionStats()
        result = convert_file(str(main), stats2, {str(main): None})
        assert result == str(v4)
        assert v4.read_text() == first_content
        assert not (tmp_path / "v4" / "output-v4-deprecated.conf").exists()
        assert len(stats2.files_processed) == 0
        assert len(stats2.deprecated_files) == 0

    def test_overwrite_when_v4_content_differs(self, tmp_path):
        """Should overwrite when existing -v4 has different content."""
        main = tmp_path / "output.conf"
        main.write_text("[General]\nudp-priority = true\n")

        (tmp_path / "v4").mkdir()
        v4 = tmp_path / "v4" / "output-v4.conf"
        v4.write_text("stale content")

        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})
        assert result == str(v4)
        assert v4.read_text() != "stale content"
        assert (tmp_path / "v4" / "output-v4-deprecated.conf").exists()

    def test_subfile_skip_preserves_v4_reference(self, tmp_path):
        """When sub-file -v4 is skipped, parent still references -v4 path."""
        proxies = tmp_path / "proxies.conf"
        proxies.write_text("HY2 = hysteria2, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include proxies.conf\n")

        # First run
        convert_file(str(main), ConversionStats(), {str(main): None})

        # Second run
        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})
        assert result is not None
        content = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "proxies-v4.conf" in content


# --- T17: Deprecated files sent to trash ---

class TestDeprecatedSendToTrash:
    def test_deprecated_files_sent_to_trash(self, tmp_path, monkeypatch):
        """main() should call send2trash instead of os.remove for deprecated files."""
        main_conf = tmp_path / "output.conf"
        main_conf.write_text("[General]\nudp-priority = true\n")

        # Create stale -v4 so a deprecated backup is generated
        (tmp_path / "v4").mkdir()
        existing = tmp_path / "v4" / "output-v4.conf"
        existing.write_text("old content")

        # Run convert_file to produce deprecated file
        import types
        from converter import main as converter_main

        monkeypatch.setattr("sys.argv", ["converter.py", str(main_conf)])
        monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: True))
        monkeypatch.setattr("builtins.input", lambda _: "y")

        with patch("converter.send2trash") as mock_trash:
            converter_main()
            assert mock_trash.call_count == 1
            trashed = mock_trash.call_args[0][0]
            assert "deprecated" in trashed


# --- T18: Managed config detection ---

class TestIsManagedConfig:
    def test_managed_on_first_line(self):
        from converter import is_managed_config
        assert is_managed_config("#!MANAGED-CONFIG https://x.com/a.conf interval=3600\n[General]\n")

    def test_managed_with_strict(self):
        from converter import is_managed_config
        assert is_managed_config("#!MANAGED-CONFIG https://x.com/a.conf interval=3600 strict=true\n")

    def test_not_managed_plain(self):
        from converter import is_managed_config
        assert not is_managed_config("[General]\nloglevel = notify\n")

    def test_not_managed_if_after_header(self):
        """Must be on the very first non-blank line. Anything non-blank before it disqualifies."""
        from converter import is_managed_config
        assert not is_managed_config("[General]\n#!MANAGED-CONFIG https://x.com/a.conf\n")

    def test_not_managed_if_commented(self):
        from converter import is_managed_config
        assert not is_managed_config("# #!MANAGED-CONFIG https://x.com/a.conf\n[General]\n")

    def test_leading_blank_lines_allowed(self):
        """Tolerate leading blank lines before the directive."""
        from converter import is_managed_config
        assert is_managed_config("\n\n#!MANAGED-CONFIG https://x.com/a.conf\n[General]\n")

    def test_empty_string(self):
        from converter import is_managed_config
        assert not is_managed_config("")


# --- T19: Managed config abandonment ---

class TestManagedAbandon:
    def test_managed_with_v5plus_is_abandoned(self, tmp_path):
        main = tmp_path / "sub.conf"
        main.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=43200 strict=true\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
        )
        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})

        assert result is None
        assert not (tmp_path / "v4" / "sub-v4.conf").exists()
        assert str(main) in stats.abandoned_files

    def test_managed_without_v5plus_passes_through(self, tmp_path):
        """Managed profile with no v5+ content → no change needed, no abandon."""
        main = tmp_path / "sub.conf"
        main.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=43200\n"
            "[Proxy]\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
        )
        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})

        assert result is None
        assert not (tmp_path / "v4" / "sub-v4.conf").exists()
        assert str(main) not in stats.abandoned_files

    def test_non_managed_with_v5plus_still_converts(self, tmp_path):
        """Non-managed file: abandon rule does not apply."""
        main = tmp_path / "sub.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
        )
        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})

        assert result == str(tmp_path / "v4" / "sub-v4.conf")
        assert (tmp_path / "v4" / "sub-v4.conf").exists()
        assert stats.abandoned_files == []

    def test_stale_v4_detected_but_not_deleted_on_abandon(self, tmp_path):
        """If a -v4 file exists from a previous run, abandoning records it in
        stats.stale_v4_files WITHOUT deleting it."""
        main = tmp_path / "sub.conf"
        main.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=43200\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        (tmp_path / "v4").mkdir()
        stale = tmp_path / "v4" / "sub-v4.conf"
        stale.write_text("stale content from earlier converter run")

        stats = ConversionStats()
        with patch("converter.send2trash") as mock_trash:
            convert_file(str(main), stats, {str(main): None})
            assert mock_trash.call_count == 0

        assert stale.exists()
        assert stale.read_text() == "stale content from earlier converter run"
        assert str(main) in stats.abandoned_files
        assert str(stale) in stats.stale_v4_files


# --- T20: Proxy Group line parsing ---

class TestParseProxyGroupLine:
    def test_select_with_members_only(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line("Proxy = select, DIRECT, HK, JP")
        assert pgl.name == "Proxy"
        assert pgl.group_type == "select"
        assert pgl.members == ["DIRECT", "HK", "JP"]
        assert pgl.options == []

    def test_select_with_quoted_members(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line('✈️ Proxy = select, "💼 Work", "♻️ Auto", DIRECT')
        assert pgl.name == "✈️ Proxy"
        assert pgl.members == ['"💼 Work"', '"♻️ Auto"', "DIRECT"]

    def test_url_test_with_options(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line("Auto = url-test, HK, JP, url=http://x.com/204, interval=300")
        assert pgl.group_type == "url-test"
        assert pgl.members == ["HK", "JP"]
        assert pgl.options == [("url", "http://x.com/204"), ("interval", "300")]

    def test_policy_path_is_an_option_not_a_member(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line("Auto = smart, policy-path=proxies.conf, interval=300")
        assert pgl.members == []
        assert pgl.options == [("policy-path", "proxies.conf"), ("interval", "300")]

    def test_mixed_members_and_policy_path(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line(
            'Proxy = select, "💼 Work", "♻️ Auto", policy-path=provider.conf'
        )
        assert pgl.members == ['"💼 Work"', '"♻️ Auto"']
        assert pgl.options == [("policy-path", "provider.conf")]

    def test_include_all_proxies_is_an_option(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line(
            "AI = select, REJECT, include-all-proxies=1, policy-regex-filter=(HK|JP)"
        )
        assert pgl.members == ["REJECT"]
        assert ("include-all-proxies", "1") in pgl.options

    def test_comment_line_returns_none(self):
        from converter import parse_proxy_group_line
        assert parse_proxy_group_line("# Proxy = select, HK") is None

    def test_section_header_returns_none(self):
        from converter import parse_proxy_group_line
        assert parse_proxy_group_line("[Proxy Group]") is None

    def test_extra_whitespace_tolerated(self):
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line("  Proxy  =  select  ,  HK  ,  JP  ")
        assert pgl.name == "Proxy"
        assert pgl.group_type == "select"
        assert pgl.members == ["HK", "JP"]

    def test_duplicate_policy_path_preserved_as_list(self):
        """List-of-tuples for options preserves duplicate keys like two policy-paths."""
        from converter import parse_proxy_group_line
        pgl = parse_proxy_group_line(
            "Mix = select, policy-path=https://x.com/a.conf, policy-path=sub.conf"
        )
        assert pgl.members == []
        assert pgl.options == [
            ("policy-path", "https://x.com/a.conf"),
            ("policy-path", "sub.conf"),
        ]


class TestFormatProxyGroupLine:
    def test_roundtrip_simple(self):
        from converter import parse_proxy_group_line, format_proxy_group_line
        line = "Proxy = select, DIRECT, HK, JP"
        assert format_proxy_group_line(parse_proxy_group_line(line)) == line

    def test_roundtrip_with_options(self):
        from converter import parse_proxy_group_line, format_proxy_group_line
        line = "Auto = url-test, HK, JP, url=http://x.com/204, interval=300"
        assert format_proxy_group_line(parse_proxy_group_line(line)) == line

    def test_roundtrip_quoted_members(self):
        from converter import parse_proxy_group_line, format_proxy_group_line
        line = '✈️ Proxy = select, "💼 Work", "♻️ Auto", DIRECT'
        assert format_proxy_group_line(parse_proxy_group_line(line)) == line

    def test_format_with_no_members(self):
        from converter import ProxyGroupLine, format_proxy_group_line
        pgl = ProxyGroupLine(
            name="Auto", group_type="url-test", members=[], options=[("interval", "300")]
        )
        assert format_proxy_group_line(pgl) == "Auto = url-test, interval=300"

    def test_format_with_empty_options(self):
        from converter import ProxyGroupLine, format_proxy_group_line
        pgl = ProxyGroupLine(
            name="Proxy", group_type="select", members=["HK", "JP"], options=[]
        )
        assert format_proxy_group_line(pgl) == "Proxy = select, HK, JP"


# --- T21: Rule policy extraction ---

class TestExtractRulePolicy:
    def test_domain_suffix(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("DOMAIN-SUFFIX,example.com,DIRECT") == "DIRECT"

    def test_quoted_policy(self):
        from converter import extract_rule_policy
        assert extract_rule_policy('DOMAIN,foo.com,"✈️ Proxy"') == '"✈️ Proxy"'

    def test_policy_with_emoji(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("DOMAIN,foo.com,♻️ Auto") == "♻️ Auto"

    def test_ip_cidr_with_no_resolve(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("IP-CIDR,1.2.3.4/32,DIRECT,no-resolve") == "DIRECT"

    def test_geoip_with_force_remote_dns(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("GEOIP,CN,DIRECT,force-remote-dns") == "DIRECT"

    def test_rule_set(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("RULE-SET,https://x.com/list.list,Proxy") == "Proxy"

    def test_and_rule(self):
        from converter import extract_rule_policy
        assert extract_rule_policy(
            "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),DIRECT"
        ) == "DIRECT"

    def test_or_rule_with_quoted_policy(self):
        from converter import extract_rule_policy
        assert extract_rule_policy(
            'OR,((DOMAIN,a.com),(DOMAIN,b.com)),"✈️ Proxy"'
        ) == '"✈️ Proxy"'

    def test_final_rule(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("FINAL,Proxy,dns-failed") == "Proxy"

    def test_comment_returns_none(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("# DOMAIN,foo.com,DIRECT") is None

    def test_section_header_returns_none(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("[Rule]") is None

    def test_empty_returns_none(self):
        from converter import extract_rule_policy
        assert extract_rule_policy("") is None


# --- T22: Include list parsing ---

class TestParseIncludeList:
    def test_single_file(self):
        from converter import parse_include_list
        assert parse_include_list("#!include proxies.conf") == ["proxies.conf"]

    def test_multiple_files(self):
        from converter import parse_include_list
        assert parse_include_list("#!include a.conf, b.conf, c.dconf") == [
            "a.conf", "b.conf", "c.dconf",
        ]

    def test_extra_whitespace(self):
        from converter import parse_include_list
        assert parse_include_list("#!include   a.conf  ,  b.conf  ") == ["a.conf", "b.conf"]

    def test_url_and_local_mixed(self):
        from converter import parse_include_list
        assert parse_include_list(
            "#!include https://x.com/a.conf, local.conf"
        ) == ["https://x.com/a.conf", "local.conf"]

    def test_not_an_include(self):
        from converter import parse_include_list
        assert parse_include_list("[General]") is None
        assert parse_include_list("# comment") is None
        assert parse_include_list("") is None


class TestFormatIncludeList:
    def test_single(self):
        from converter import format_include_list
        assert format_include_list(["a.conf"]) == "#!include a.conf"

    def test_multiple(self):
        from converter import format_include_list
        assert format_include_list(["a.conf", "b.conf"]) == "#!include a.conf, b.conf"

    def test_empty_returns_none(self):
        """Empty list → None so caller knows to comment the whole line."""
        from converter import format_include_list
        assert format_include_list([]) is None


# --- T23: Pipeline skeleton regression ---

class TestPipelineSkeleton:
    def test_pipeline_runs_end_to_end(self, tmp_path):
        """Pipeline.run must produce the same output as the old convert_file."""
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\nHY = hysteria2, 1.2.3.4, 443, password=pwd\n")

        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})

        assert result == str(tmp_path / "v4" / "main-v4.conf")
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+]" in out

    def test_pipeline_skip_unchanged(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text("[General]\nloglevel = notify\n")

        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})
        assert result is None
        assert not (tmp_path / "v4" / "main-v4.conf").exists()

    def test_pipeline_include_recursion(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include sub.conf\n")

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})

        assert (tmp_path / "v4" / "sub-v4.conf").exists()
        assert (tmp_path / "v4" / "main-v4.conf").exists()
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include sub-v4.conf" in main_out


# --- T24: Single-file cascade (proxy → proxy group) ---

class TestSingleFileProxyCascade:
    def test_group_member_removed_when_proxy_deleted(self, tmp_path):
        """A v5+ proxy is commented; a group that listed it drops the reference."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Proxy = select, JP, HK\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+] JP = anytls" in out
        assert "Proxy = select, HK" in out

    def test_group_becomes_empty_after_cascade(self, tmp_path):
        """A group with only v5+ members becomes empty → tag as cascade."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "US = hysteria2, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Fast = url-test, JP, US\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] Fast = url-test" in out

    def test_group_with_builtin_survives(self, tmp_path):
        """Group retaining a built-in policy is still valid."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Block = select, REJECT, JP, DIRECT\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Block = select, REJECT, DIRECT" in out
        assert "# [V5+ cascade]" not in out

    def test_group_with_include_all_survives(self, tmp_path):
        """include-all-proxies=1 counts as implicit member supply."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Auto = url-test, JP, include-all-proxies=1, interval=300\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade]" not in out
        assert "Auto = url-test, include-all-proxies=1, interval=300" in out

    def test_cascade_propagates_to_referencing_group(self, tmp_path):
        """Group A loses all members → Group B that referenced A now has a dangling ref."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
            "Outer = select, OnlyV5, HK\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] OnlyV5 = select" in out
        assert "Outer = select, HK" in out

    def test_pre_existing_empty_group_left_alone(self, tmp_path):
        """A group that was already empty before our cleanup must not be touched."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Auto = smart, interval=300\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        # smart → url-test still happens (direct hit)
        assert "Auto = url-test, interval=300" in out
        # but NO cascade tag, because we removed nothing from Auto
        assert "# [V5+ cascade]" not in out

    def test_quoted_member_cascade(self, tmp_path):
        """Quoted member names must also be recognized for deletion."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            '"🇯🇵 JP" = anytls, 1.2.3.4, 443, password=pwd\n'
            '"🇭🇰 HK" = trojan, 5.6.7.8, 443, password=pwd\n'
            "\n"
            "[Proxy Group]\n"
            'Proxy = select, "🇯🇵 JP", "🇭🇰 HK"\n'
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert 'Proxy = select, "🇭🇰 HK"' in out


# --- T25: Single-file cascade — rules ---

class TestSingleFileRuleCascade:
    def test_rule_commented_when_policy_deleted(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,foo.com,JP\n"
            "DOMAIN,bar.com,HK\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] DOMAIN,foo.com,JP" in out
        assert "DOMAIN,bar.com,HK" in out  # unchanged

    def test_rule_with_cascade_deleted_group(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,foo.com,OnlyV5\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] OnlyV5 = select" in out
        assert "# [V5+ cascade] DOMAIN,foo.com,OnlyV5" in out

    def test_and_rule_cascade(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Rule]\n"
            "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),JP\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),JP" in out


# --- T26: Cross-file cascade — owned names propagate ---

class TestCrossFileOwnedNames:
    def test_abandoned_proxies_removed_from_parent_group(self, tmp_path):
        """When a sub-file is abandoned, proxy names defined inside it must
        propagate into the parent's deleted_names so the parent's Proxy Group
        members referencing those names (by name) get removed.

        (Include-line cleanup is Task 12 and tested separately.)"""
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "LOCAL = ss, 9.9.9.9, 443, encrypt-method=aes-256-gcm, password=pwd\n"
            "#!include sub.conf\n"
            "\n"
            "[Proxy Group]\n"
            "Proxy = select, LOCAL, JP, HK\n"
        )

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})

        assert not (tmp_path / "v4" / "sub-v4.conf").exists()
        assert str(sub) in stats.abandoned_files

        main_v4 = tmp_path / "v4" / "main-v4.conf"
        assert main_v4.exists()
        out = main_v4.read_text()

        # After cross-file propagation: JP and HK (defined in abandoned sub.conf)
        # must be removed from the Proxy group's member list. LOCAL stays.
        assert "Proxy = select, LOCAL" in out
        # Sanity: no stray JP/HK as members in the group line
        for out_line in out.splitlines():
            if out_line.startswith("Proxy = select"):
                # Members come after `select, ` until the first key=value
                members_part = out_line.split(" = select, ", 1)[1]
                members = [t.strip() for t in members_part.split(",") if "=" not in t]
                assert "JP" not in members
                assert "HK" not in members
                break
        else:
            assert False, "Proxy group line not found in output"


# --- T27: Cross-file cascade — policy-path → abandoned ---

class TestCrossFilePolicyPath:
    def test_policy_path_option_stripped(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "#!include sub.conf\n"
            "[Proxy Group]\n"
            'Proxy = select, "💼 Work", "🧑‍💻 VPS", policy-path=sub.conf\n'
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert 'Proxy = select, "💼 Work", "🧑‍💻 VPS"' in out
        assert "policy-path=sub.conf" not in out

    def test_group_becomes_empty_after_policy_path_stripped(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "#!include sub.conf\n"
            "[Proxy Group]\n"
            "Auto = smart, policy-path=sub.conf, interval=300\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        # smart → url-test direct hit, then cascade empties the group
        assert "# [V5+ cascade] Auto = url-test, interval=300" in out

    def test_http_policy_path_not_stripped(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "#!include sub.conf\n"
            "[Proxy Group]\n"
            "Mix = select, policy-path=https://example.com/a.conf, policy-path=sub.conf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=https://example.com/a.conf" in out
        assert "policy-path=sub.conf" not in out


# --- T28: Cross-file cascade — #!include → abandoned ---

class TestCrossFileInclude:
    def test_abandoned_include_entry_removed(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        other = tmp_path / "other.conf"
        other.write_text(
            "[Proxy]\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include sub.conf, other.conf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include other-v4.conf" in out
        assert (tmp_path / "v4" / "other-v4.conf").exists()
        assert "sub.conf" not in out

    def test_sole_abandoned_include_commented(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[General]\nloglevel = notify\n"
            "[Proxy]\n"
            "#!include sub.conf\n"
            "LOCAL = ss, 9.9.9.9, 443, encrypt-method=aes-256-gcm, password=pwd\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] #!include sub.conf" in out
        assert "LOCAL = ss" in out

    def test_mixed_include_partial_abandon(self, tmp_path):
        """sub1 abandoned (managed v5+), sub2 converted normally."""
        sub1 = tmp_path / "sub1.conf"
        sub1.write_text(
            "#!MANAGED-CONFIG https://x.com/sub1.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        sub2 = tmp_path / "sub2.conf"
        sub2.write_text(
            "[Proxy]\n"
            "SNELL = snell, 5.6.7.8, 443, psk=pwd, version=5\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include sub1.conf, sub2.conf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include sub2-v4.conf" in out
        assert "sub1.conf" not in out
        assert "sub1-v4.conf" not in out


# --- T29: End-to-end real-world scenario ---

class TestRealWorldCascade:
    def test_home_conf_with_abandoned_provider(self, tmp_path):
        """Realistic multi-file layout: managed profile + sub-files."""
        provider = tmp_path / "provider-managed.conf"
        provider.write_text(
            "#!MANAGED-CONFIG https://managed.example.com/api/v1/abc interval=43200 strict=true\n"
            "[Proxy]\n"
            "🇯🇵 日本 = anytls, jp.airport.example, 35000, password=pwd\n"
            "🇭🇰 香港 = trojan, hk.airport.example, 443, password=pwd\n"
            "🇺🇸 美国 = anytls, us.airport.example, 35000, password=pwd\n"
        )
        (tmp_path / "work-vps.dconf").write_text(
            "[Proxy]\n🇺🇸 VPS-US-SNELL = snell, vps.example.com, 20443, psk=pwd, version=5\n"
        )
        (tmp_path / "own-vps.dconf").write_text(
            "[Proxy]\n# commented out\n"
        )
        (tmp_path / "own-lab.dconf").write_text(
            "[Proxy]\n🏡 HomeNode = snell, home.x, 20161, psk=pwd, version=5\n"
        )

        home = tmp_path / "profile.conf"
        home.write_text(
            "[General]\n"
            "loglevel = notify\n"
            "proxy-test-url = http://cp.cloudflare.com/generate_204\n"
            "\n"
            "[Proxy]\n"
            "#!include provider-managed.conf, work-vps.dconf, own-vps.dconf, own-lab.dconf\n"
            "\n"
            "[Proxy Group]\n"
            '✈️ Proxy = select, "💼 Work", "♻️ Auto", "🧑‍💻 VPS", "🏡 Home", policy-path=provider-managed.conf\n'
            "♻️ Auto = smart, policy-path=provider-managed.conf, interval=300\n"
            '💼 Work = select, include-all-proxies=1\n'
            '🧑‍💻 VPS = select, include-all-proxies=1\n'
            '🏡 Home = select, include-all-proxies=1\n'
            "\n"
            "[Rule]\n"
            'DOMAIN-SUFFIX,example.com,"✈️ Proxy"\n'
            "FINAL,✈️ Proxy\n"
        )

        stats = ConversionStats()
        convert_file(str(home), stats, {str(home): None})

        # 1. provider-managed.conf abandoned — no -v4 file written
        assert not (tmp_path / "v4" / "provider-managed-v4.conf").exists()
        assert str(provider) in stats.abandoned_files

        # 2. profile-v4.conf produced
        home_v4 = tmp_path / "v4" / "profile-v4.conf"
        assert home_v4.exists()
        out = home_v4.read_text()

        # 3. Include line: provider removed, work/own-lab rewritten to -v4,
        #    own-vps kept (pure v4, no conversion)
        assert "provider-managed.conf" not in out
        assert "provider-managed-v4.conf" not in out
        assert "work-vps-v4.dconf" in out
        assert "own-lab-v4.dconf" in out
        assert "own-vps-v4.dconf" in out
        assert (tmp_path / "v4" / "own-vps-v4.dconf").exists()

        # 4. ✈️ Proxy lost policy-path, lost ♻️ Auto (cascaded), kept other 3
        assert '✈️ Proxy = select, "💼 Work", "🧑‍💻 VPS", "🏡 Home"' in out

        # 5. ♻️ Auto cascaded to empty → commented
        assert "# [V5+ cascade] ♻️ Auto = url-test, interval=300" in out

        # 6. Other Proxy Groups untouched
        assert '💼 Work = select, include-all-proxies=1' in out

        # 7. Rules unchanged (✈️ Proxy still exists)
        assert 'DOMAIN-SUFFIX,example.com,"✈️ Proxy"' in out
        assert "FINAL,✈️ Proxy" in out

        # 8. Sub-file work-vps-v4.dconf has Snell version downgraded
        assert (tmp_path / "v4" / "work-vps-v4.dconf").exists()
        work_out = (tmp_path / "v4" / "work-vps-v4.dconf").read_text()
        assert "version=4" in work_out
        assert "version=5" not in work_out

    def test_stale_provider_v4_detected_not_deleted(self, tmp_path):
        """If provider-v4 exists from a previous run, it's recorded in
        stats.stale_v4_files but NOT auto-deleted."""
        provider = tmp_path / "provider.conf"
        provider.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        (tmp_path / "v4").mkdir()
        stale = tmp_path / "v4" / "provider-v4.conf"
        stale.write_text("stale content")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include provider.conf\n")

        stats = ConversionStats()
        with patch("converter.send2trash") as mock_trash:
            convert_file(str(main), stats, {str(main): None})
            # send2trash called only for deprecated_files path, NOT for stale v4
            assert mock_trash.call_count == 0

        assert stale.exists()
        assert stale.read_text() == "stale content"
        assert str(stale) in stats.stale_v4_files
        assert str(provider) in stats.abandoned_files


# --- T30: Stats reporting ---

class TestStatsReporting:
    def test_cascade_count_tracked(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,foo.com,OnlyV5\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        # Exactly: JP commented (direct), OnlyV5 cascade, rule cascade
        assert stats.lines_commented == 3

    def test_abandoned_files_tracked(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include sub.conf\n")

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})

        assert len(stats.abandoned_files) == 1
        assert str(sub) in stats.abandoned_files


# --- T31: unquote() direct tests ---

class TestUnquote:
    def test_quoted_name(self):
        assert unquote('"Hello"') == "Hello"

    def test_unquoted_name(self):
        assert unquote("Hello") == "Hello"

    def test_empty_string(self):
        assert unquote("") == ""

    def test_single_quote_char(self):
        assert unquote('"') == '"'

    def test_empty_quotes(self):
        assert unquote('""') == ""

    def test_emoji_quoted(self):
        assert unquote('"✈️ Proxy"') == "✈️ Proxy"

    def test_only_opening_quote(self):
        assert unquote('"Hello') == '"Hello'

    def test_only_closing_quote(self):
        assert unquote('Hello"') == 'Hello"'


# --- T32: has_effective_members() direct tests ---

class TestHasEffectiveMembers:
    def test_explicit_member_alive(self):
        pgl = ProxyGroupLine("G", "select", ["HK", "JP"], [])
        assert has_effective_members(pgl, {"JP"}, set()) is True

    def test_all_members_deleted(self):
        pgl = ProxyGroupLine("G", "select", ["JP"], [])
        assert has_effective_members(pgl, {"JP"}, set()) is False

    def test_no_members_no_options(self):
        pgl = ProxyGroupLine("G", "select", [], [])
        assert has_effective_members(pgl, set(), set()) is False

    def test_include_all_proxies_1(self):
        pgl = ProxyGroupLine("G", "url-test", [], [("include-all-proxies", "1")])
        assert has_effective_members(pgl, set(), set()) is True

    def test_include_all_proxies_true(self):
        pgl = ProxyGroupLine("G", "url-test", [], [("include-all-proxies", "true")])
        assert has_effective_members(pgl, set(), set()) is True

    def test_include_all_proxies_0(self):
        pgl = ProxyGroupLine("G", "url-test", [], [("include-all-proxies", "0")])
        assert has_effective_members(pgl, set(), set()) is False

    def test_policy_path_http(self):
        pgl = ProxyGroupLine("G", "select", [], [("policy-path", "https://x.com/a.conf")])
        assert has_effective_members(pgl, set(), set()) is True

    def test_policy_path_local_not_abandoned(self):
        pgl = ProxyGroupLine("G", "select", [], [("policy-path", "sub.conf")])
        assert has_effective_members(pgl, set(), set()) is True

    def test_policy_path_local_abandoned(self):
        pgl = ProxyGroupLine("G", "select", [], [("policy-path", "sub.conf")])
        assert has_effective_members(pgl, set(), {"sub.conf"}) is False

    def test_mixed_abandoned_and_http_policy_paths(self):
        pgl = ProxyGroupLine("G", "select", [], [
            ("policy-path", "sub.conf"),
            ("policy-path", "https://x.com/a.conf"),
        ])
        assert has_effective_members(pgl, set(), {"sub.conf"}) is True

    def test_builtin_member_survives(self):
        """DIRECT/REJECT are never in deleted_names so they count as alive."""
        pgl = ProxyGroupLine("G", "select", ["DIRECT"], [])
        assert has_effective_members(pgl, set(), set()) is True

    def test_quoted_member_deleted(self):
        pgl = ProxyGroupLine("G", "select", ['"🇯🇵 JP"'], [])
        assert has_effective_members(pgl, {"🇯🇵 JP"}, set()) is False


# --- T33: _split_top_level_commas() direct tests ---

class TestSplitTopLevelCommas:
    def test_simple(self):
        assert _split_top_level_commas("a,b,c") == ["a", "b", "c"]

    def test_no_commas(self):
        assert _split_top_level_commas("abc") == ["abc"]

    def test_empty_string(self):
        assert _split_top_level_commas("") == [""]

    def test_nested_parens(self):
        result = _split_top_level_commas("AND,((a,b),(c,d)),DIRECT")
        assert result == ["AND", "((a,b),(c,d))", "DIRECT"]

    def test_deeply_nested(self):
        result = _split_top_level_commas("OR,((AND,((a,b),(c,d))),(e,f)),Proxy")
        assert result == ["OR", "((AND,((a,b),(c,d))),(e,f))", "Proxy"]

    def test_no_nesting(self):
        result = _split_top_level_commas("DOMAIN-SUFFIX,example.com,DIRECT")
        assert result == ["DOMAIN-SUFFIX", "example.com", "DIRECT"]


# --- T34: compute_sections() direct tests ---

class TestComputeSections:
    def test_basic_sections(self):
        lines = ["[General]", "a=b", "[Proxy]", "X=y"]
        assert compute_sections(lines) == ["General", "General", "Proxy", "Proxy"]

    def test_no_section_header(self):
        lines = ["a=b", "c=d"]
        assert compute_sections(lines) == [None, None]

    def test_with_default_section(self):
        lines = ["a=b", "c=d", "[Rule]", "x"]
        assert compute_sections(lines, default_section="Proxy") == [
            "Proxy", "Proxy", "Rule", "Rule",
        ]

    def test_consecutive_headers(self):
        lines = ["[General]", "[Proxy]", "[Rule]"]
        assert compute_sections(lines) == ["General", "Proxy", "Rule"]

    def test_empty_lines(self):
        lines = ["[General]", "", "a=b", ""]
        assert compute_sections(lines) == ["General", "General", "General", "General"]


# --- T35: Multi-level cascade (3+ levels) ---

class TestMultiLevelCascade:
    def test_three_level_group_cascade(self, tmp_path):
        """A→B→C: proxy deleted → group B empty → group C loses B → C empty."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Inner = select, JP\n"
            "Middle = select, Inner\n"
            "Outer = select, Middle\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] Inner = select" in out
        assert "# [V5+ cascade] Middle = select" in out
        assert "# [V5+ cascade] Outer = select" in out

    def test_four_level_cascade_with_survivor(self, tmp_path):
        """Deep chain but one group has a builtin member → survives."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "L1 = select, JP\n"
            "L2 = select, L1\n"
            "L3 = select, L2, DIRECT\n"
            "L4 = select, L3, HK\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] L1 = select" in out
        assert "# [V5+ cascade] L2 = select" in out
        # L3 survives because DIRECT is a builtin
        assert "L3 = select, DIRECT" in out
        assert "# [V5+ cascade] L3" not in out
        # L4 keeps both L3 and HK
        assert "L4 = select, L3, HK" in out


# --- T36: FINAL rule cascade ---

class TestFinalRuleCascade:
    def test_final_rule_policy_cascade_deleted(self, tmp_path):
        """FINAL,GroupName where GroupName gets cascade-deleted."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
            "\n"
            "[Rule]\n"
            "FINAL,OnlyV5\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] OnlyV5 = select" in out
        assert "# [V5+ cascade] FINAL,OnlyV5" in out

    def test_final_rule_with_dns_failed_cascade(self, tmp_path):
        """FINAL,GroupName,dns-failed — trailing option must not confuse policy extraction."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
            "\n"
            "[Rule]\n"
            "FINAL,OnlyV5,dns-failed\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] FINAL,OnlyV5,dns-failed" in out


# --- T37: Snell version regex boundary ---

class TestSnellVersionBoundary:
    def test_version_50_not_downgraded(self):
        """version=50 must NOT be matched by the \\b boundary; like any
        version above 5 it has no v4 equivalent and is disabled instead."""
        result = convert("""
            [Proxy]
            S1 = snell, x.com, 443, psk=pwd, version=50
        """)
        assert "version=50" in result
        assert "version=4" not in result
        assert result.splitlines()[1].startswith("# [V5+] S1 = snell")

    def test_version_5_end_of_line(self):
        """version=5 at the very end of the line."""
        result = convert("""
            [Proxy]
            S1 = snell, x.com, 443, psk=pwd, version=5
        """)
        assert "version=4" in result
        assert "version=5" not in result

    def test_snell_version5_and_shadow_tls3(self):
        """Both downgrades on a single proxy line."""
        result = convert("""
            [Proxy]
            S1 = snell, x.com, 443, psk=pwd, version=5, shadow-tls-version=3, shadow-tls-password=abc
        """)
        assert "version=4" in result
        assert "version=5" not in result
        assert "shadow-tls-version=2" in result
        assert "shadow-tls-version=3" not in result
        assert "shadow-tls-password=abc" in result


# --- T37b: Snell version=6+ has no v4 equivalent: disabled like anytls ---

class TestSnellVersion6:
    def test_version6_commented(self):
        stats = ConversionStats()
        result = convert("""
            [Proxy]
            S6 = snell, x.com, 443, psk=pwd, version=6
            S5 = snell, y.com, 443, psk=pwd, version=5
        """, stats=stats)
        lines = result.splitlines()
        assert lines[1] == "# [V5+] S6 = snell, x.com, 443, psk=pwd, version=6"
        assert lines[2] == "S5 = snell, y.com, 443, psk=pwd, version=4"
        assert stats.lines_commented == 1
        assert ("注释", "S6 (snell version=6)") in [(c[3], c[4]) for c in stats.changes]

    def test_version_7_also_commented(self):
        result = convert("""
            [Proxy]
            S7 = snell, x.com, 443, psk=pwd, version=7
        """)
        assert result.splitlines()[1].startswith("# [V5+] S7 = snell")

    def test_shadow_tls_version_not_mistaken_for_snell_version(self):
        result = convert("""
            [Proxy]
            S = snell, x.com, 443, psk=pwd, version=4, shadow-tls-version=6
        """)
        assert not result.splitlines()[1].startswith("#")

    def test_non_snell_version_param_ignored(self):
        result = convert("""
            [Proxy]
            T = trojan, x.com, 443, password=pwd, version=6
        """)
        assert not result.splitlines()[1].startswith("#")

    def test_cross_file_cascade(self, tmp_path):
        """A v6 node cascades exactly like an anytls node: removed from
        groups, emptied groups and their rules commented."""
        nodes = tmp_path / "nodes.dconf"
        nodes.write_text(
            "S6 = snell, 1.2.3.4, 443, psk=pwd, version=6\n"
            "S5 = snell, 5.6.7.8, 443, psk=pwd, version=5\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include nodes.dconf\n"
            "[Proxy Group]\n"
            "Mixed = select, S6, S5\n"
            "Only6 = select, S6\n"
            "[Rule]\n"
            "DOMAIN,a.com,Only6\n"
            "DOMAIN,b.com,Mixed\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        nodes_out = (tmp_path / "v4" / "nodes-v4.dconf").read_text().splitlines()
        assert nodes_out[0] == "# [V5+] S6 = snell, 1.2.3.4, 443, psk=pwd, version=6"
        assert nodes_out[1] == "S5 = snell, 5.6.7.8, 443, psk=pwd, version=4"
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text().splitlines()
        assert "Mixed = select, S5" in main_out
        assert "# [V5+ cascade] Only6 = select" in main_out
        assert "# [V5+ cascade] DOMAIN,a.com,Only6" in main_out
        assert "DOMAIN,b.com,Mixed" in main_out

    def test_commented_version6_left_verbatim(self, tmp_path):
        """Already disabled by the user: no v4 rewrite, no extra tag."""
        nodes = tmp_path / "nodes.dconf"
        nodes.write_text(
            "# OFF = snell, 1.2.3.4, 443, psk=pwd, version=6\n"
            "LIVE = snell, 5.6.7.8, 443, psk=pwd, version=5\n"
        )
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include nodes.dconf\n")
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        out = (tmp_path / "v4" / "nodes-v4.dconf").read_text().splitlines()
        assert out[0] == "# OFF = snell, 1.2.3.4, 443, psk=pwd, version=6"
        assert out[1] == "LIVE = snell, 5.6.7.8, 443, psk=pwd, version=4"
        assert stats.lines_commented == 0


# --- T37c: Shadowsocks 2022 (iOS 5.14.0+ / Mac 5.9.0+) has no v4 equivalent ---

class TestShadowsocks2022:
    def test_ss2022_commented_legacy_kept(self):
        stats = ConversionStats()
        result = convert("""
            [Proxy]
            A = ss, x.com, 443, encrypt-method=2022-blake3-aes-128-gcm, password=pwd
            B = ss, y.com, 443, encrypt-method=2022-blake3-aes-256-gcm, password=pwd
            C = ss, z.com, 443, encrypt-method=aes-128-gcm, password=pwd
        """, stats=stats)
        lines = result.splitlines()
        assert lines[1] == "# [V5+] A = ss, x.com, 443, encrypt-method=2022-blake3-aes-128-gcm, password=pwd"
        assert lines[2] == "# [V5+] B = ss, y.com, 443, encrypt-method=2022-blake3-aes-256-gcm, password=pwd"
        assert lines[3] == "C = ss, z.com, 443, encrypt-method=aes-128-gcm, password=pwd"
        assert stats.lines_commented == 2
        assert ("注释", "A (ss encrypt-method=2022-blake3-aes-128-gcm)") in [(c[3], c[4]) for c in stats.changes]

    def test_key_case_insensitive(self):
        result = convert("""
            [Proxy]
            A = ss, x.com, 443, Encrypt-Method=2022-blake3-aes-128-gcm, password=pwd
        """)
        assert result.splitlines()[1].startswith("# [V5+] A = ss")

    def test_udp_port_removed(self):
        result = convert("""
            [Proxy]
            C = ss, z.com, 443, encrypt-method=aes-128-gcm, password=pwd, udp-port=2345
        """)
        assert result.splitlines()[1] == "C = ss, z.com, 443, encrypt-method=aes-128-gcm, password=pwd"

    def test_cross_file_cascade(self, tmp_path):
        nodes = tmp_path / "nodes.dconf"
        nodes.write_text(
            "S128 = ss, 1.2.3.4, 443, encrypt-method=2022-blake3-aes-128-gcm, password=pwd\n"
            "S256 = ss, 1.2.3.4, 444, encrypt-method=2022-blake3-aes-256-gcm, password=pwd\n"
            "OLD = ss, 5.6.7.8, 443, encrypt-method=aes-128-gcm, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include nodes.dconf\n"
            "[Proxy Group]\n"
            "Mixed = select, S128, S256, OLD\n"
            "Only2022 = select, S128, S256\n"
            "[Rule]\n"
            "DOMAIN,a.com,Only2022\n"
            "DOMAIN,b.com,Mixed\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        nodes_out = (tmp_path / "v4" / "nodes-v4.dconf").read_text().splitlines()
        assert nodes_out[0].startswith("# [V5+] S128 = ss")
        assert nodes_out[1].startswith("# [V5+] S256 = ss")
        assert nodes_out[2] == "OLD = ss, 5.6.7.8, 443, encrypt-method=aes-128-gcm, password=pwd"
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text().splitlines()
        assert "Mixed = select, OLD" in main_out
        assert "# [V5+ cascade] Only2022 = select" in main_out
        assert "# [V5+ cascade] DOMAIN,a.com,Only2022" in main_out
        assert "DOMAIN,b.com,Mixed" in main_out


# --- T38: Proxy name extraction with special characters ---

class TestProxyNameExtraction:
    def test_password_with_equals(self):
        """Proxy password containing '=' must not break name extraction."""
        result = convert("""
            [Proxy]
            MyProxy = ss, 1.2.3.4, 8000, encrypt-method=aes-256-gcm, password=abc=def=ghi
        """)
        # Should pass through unchanged (v4-compatible proxy)
        assert "MyProxy = ss" in result

    def test_proxy_name_with_spaces(self):
        result = convert("""
            [Proxy]
            My Proxy = trojan, 1.2.3.4, 443, password=pwd
        """)
        assert "My Proxy = trojan" in result

    def test_proxy_name_quoted_in_section(self):
        """Quoted proxy name with emoji — common in Chinese configs."""
        result = convert("""
            [Proxy]
            "🇯🇵 东京" = anytls, 1.2.3.4, 443, password=pwd
        """)
        assert '# [V5+] "🇯🇵 东京" = anytls' in result


# --- T39: convert_content with default_section (sub-file scenario) ---

class TestDefaultSection:
    def test_subfile_no_section_header_proxy(self):
        """Sub-file without [Proxy] header, default_section='Proxy'."""
        stats = ConversionStats()
        content = "HY2 = hysteria2, 1.2.3.4, 443, password=pwd\nT1 = trojan, 5.6.7.8, 443, password=pwd"
        result = convert_content(content, "/tmp", stats, {}, default_section="Proxy", filename="sub.conf")
        assert "# [V5+] HY2 = hysteria2" in result
        assert "T1 = trojan" in result
        assert stats.lines_commented == 1

    def test_subfile_no_section_header_default_none(self):
        """Sub-file without section header and no default → lines pass through untouched."""
        stats = ConversionStats()
        content = "HY2 = hysteria2, 1.2.3.4, 443, password=pwd"
        result = convert_content(content, "/tmp", stats, {}, default_section=None, filename="sub.conf")
        # No section → no transform applied
        assert result == content
        assert stats.lines_commented == 0

    def test_section_header_overrides_default(self):
        """Explicit [Rule] header should override default_section='Proxy'."""
        stats = ConversionStats()
        content = "[Rule]\nHOSTNAME-TYPE,IPv4,Proxy"
        result = convert_content(content, "/tmp", stats, {}, default_section="Proxy", filename="sub.conf")
        assert "# [V5+] HOSTNAME-TYPE" in result


# --- T40: Empty / whitespace-only files ---

class TestEmptyFile:
    def test_empty_string(self):
        stats = ConversionStats()
        result = convert_content("", "/tmp", stats, {})
        assert result == ""

    def test_whitespace_only(self):
        stats = ConversionStats()
        result = convert_content("   \n\n  ", "/tmp", stats, {})
        # Should pass through without crashing
        assert stats.lines_commented == 0

    def test_empty_file_convert_file(self, tmp_path):
        main = tmp_path / "empty.conf"
        main.write_text("")
        result = convert_file(str(main), ConversionStats(), {str(main): None})
        assert result is None
        assert not (tmp_path / "v4" / "empty-v4.conf").exists()


# --- T41: Group with only builtins (no deletions involved) ---

class TestBuiltinOnlyGroup:
    def test_group_all_builtins_untouched(self, tmp_path):
        """Group with only DIRECT/REJECT members and no deletions → completely untouched."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Block = select, REJECT, DIRECT\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        # Block has no deleted members → stays exactly as-is
        assert "Block = select, REJECT, DIRECT" in out
        assert "# [V5+ cascade]" not in out

    def test_group_builtins_plus_deleted(self, tmp_path):
        """Group with builtins + deleted proxy → builtins survive, group stays."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Mixed = select, REJECT, JP, DIRECT\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Mixed = select, REJECT, DIRECT" in out
        assert "# [V5+ cascade] Mixed" not in out


# --- T42: Rule with quoted policy cascade ---

class TestRuleQuotedPolicyCascade:
    def test_quoted_policy_cascade_deleted(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            '"✈️ Fly" = select, JP\n'
            "\n"
            "[Rule]\n"
            'DOMAIN,foo.com,"✈️ Fly"\n'
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert '# [V5+ cascade] "✈️ Fly" = select' in out
        assert '# [V5+ cascade] DOMAIN,foo.com,"✈️ Fly"' in out


# --- T43: remove_proxy_params edge cases ---

class TestRemoveProxyParamsEdge:
    def test_param_at_end_of_line(self):
        line = "X = ss, 1.2.3.4, 8000, password=pwd, ecn=true"
        result, removed = remove_proxy_params(line, {"ecn"})
        assert result == "X = ss, 1.2.3.4, 8000, password=pwd"
        assert removed == ["ecn"]

    def test_param_with_quoted_value(self):
        line = 'X = ss, 1.2.3.4, 8000, password=pwd, port-hopping="5000-6000"'
        result, removed = remove_proxy_params(line, {"port-hopping"})
        assert "port-hopping" not in result
        assert removed == ["port-hopping"]

    def test_multiple_params_all_removed(self):
        line = 'X = tuic, 1.2.3.4, 443, token=pwd, port-hopping="5000-6000", port-hopping-interval=30, ecn=true'
        result, removed = remove_proxy_params(line, {"port-hopping", "port-hopping-interval", "ecn"})
        assert "port-hopping" not in result
        assert "ecn" not in result
        assert "token=pwd" in result
        assert len(removed) == 3


# --- T44: extract_rule_policy edge cases ---

class TestExtractRulePolicyEdge:
    def test_not_compound_rule(self):
        assert extract_rule_policy(
            "NOT,((DOMAIN-SUFFIX,example.com)),DIRECT"
        ) == "DIRECT"

    def test_multiple_trailing_options(self):
        assert extract_rule_policy(
            "IP-CIDR,1.2.3.4/32,Proxy,no-resolve,force-remote-dns"
        ) == "Proxy"

    def test_final_single_arg(self):
        """FINAL with just one policy, no trailing options."""
        assert extract_rule_policy("FINAL,Proxy") == "Proxy"

    def test_rule_set_with_trailing(self):
        assert extract_rule_policy(
            "RULE-SET,https://x.com/list.list,Proxy,no-resolve"
        ) == "Proxy"


# --- T45: Unknown section passthrough ---

class TestUnknownSection:
    def test_mitm_section_untouched(self):
        result = convert("""
            [MITM]
            hostname = *.example.com
            h2 = true
        """)
        assert "hostname = *.example.com" in result
        assert "h2 = true" in result
        assert "# [V5+]" not in result

    def test_header_rewrite_section_untouched(self):
        result = convert("""
            [Header Rewrite]
            ^https://example.com header-replace User-Agent test
        """)
        assert "header-replace" in result
        assert "# [V5+]" not in result

    def test_lines_before_any_section(self):
        """Lines before any section header pass through untouched."""
        result = convert("""
            # This is a comment at the top
            some-line = value
        """)
        assert "# This is a comment at the top" in result
        assert "some-line = value" in result


# --- T46: Consecutive v5+ sections ---

class TestConsecutiveV5Sections:
    def test_two_v5_sections_back_to_back(self):
        result = convert("""
            [Port Forwarding]
            0.0.0.0:6841 localhost:3306

            [Body Rewrite]
            http-response ^https://api.example.com jq '.data'

            [General]
            loglevel = notify
        """)
        assert "# [V5+] [Port Forwarding]" in result
        assert "# [V5+] 0.0.0.0:6841" in result
        assert "# [V5+] [Body Rewrite]" in result
        assert "# [V5+] http-response" in result
        # General section should be normal
        assert "loglevel = notify" in result
        assert result.count("# [V5+]") == 4


# --- T47: Cross-file cascade with multiple abandoned files ---

class TestMultipleAbandonedFiles:
    def test_two_abandoned_subfiles(self, tmp_path):
        """Two managed sub-files both abandoned; parent cleans up both."""
        sub1 = tmp_path / "sub1.conf"
        sub1.write_text(
            "#!MANAGED-CONFIG https://x.com/sub1.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        sub2 = tmp_path / "sub2.conf"
        sub2.write_text(
            "#!MANAGED-CONFIG https://x.com/sub2.conf interval=3600\n"
            "[Proxy]\n"
            "US = hysteria2, 5.6.7.8, 443, password=pwd\n"
        )
        other = tmp_path / "other.conf"
        other.write_text("HK = trojan, 9.9.9.9, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include sub1.conf, sub2.conf, other.conf\n"
            "\n"
            "[Proxy Group]\n"
            "All = select, JP, US, HK\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()

        assert str(sub1) in stats.abandoned_files
        assert str(sub2) in stats.abandoned_files
        assert "#!include other-v4.conf" in out
        assert (tmp_path / "v4" / "other-v4.conf").exists()
        assert "sub1" not in out
        assert "sub2" not in out
        assert "All = select, HK" in out


# --- T48: Cascade with rules referencing directly deleted proxy ---

class TestRuleDirectProxyCascade:
    def test_rule_references_deleted_proxy_directly(self, tmp_path):
        """Rule policy is a proxy name (not a group) that got commented."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,fast.com,JP\n"
            "DOMAIN,slow.com,HK\n"
            "FINAL,HK\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] DOMAIN,fast.com,JP" in out
        assert "DOMAIN,slow.com,HK" in out
        assert "FINAL,HK" in out


# --- T49: _preserve_indent edge cases ---

class TestPreserveIndent:
    def test_no_indent(self):
        from converter import _preserve_indent
        assert _preserve_indent("hello", "world") == "world"

    def test_spaces_indent(self):
        from converter import _preserve_indent
        assert _preserve_indent("    hello", "world") == "    world"

    def test_tab_indent(self):
        from converter import _preserve_indent
        assert _preserve_indent("\thello", "world") == "\tworld"

    def test_empty_original(self):
        from converter import _preserve_indent
        assert _preserve_indent("", "world") == "world"


# --- T50: Trailing newline preservation ---

class TestTrailingNewline:
    def test_content_with_trailing_newline(self):
        stats = ConversionStats()
        content = "[General]\nudp-priority = true\n"
        result = convert_content(content, "/tmp", stats, {})
        assert result.endswith("\n")

    def test_content_without_trailing_newline(self):
        stats = ConversionStats()
        content = "[General]\nudp-priority = true"
        result = convert_content(content, "/tmp", stats, {})
        assert not result.endswith("\n")


# --- T51: Cross-file direct-hit cascade between non-abandoned files ---

class TestCrossFileDirectHitCascade:
    def test_proxy_deleted_in_file_a_cascades_to_group_in_file_b(self, tmp_path):
        """Proxy commented in main.conf must cascade into groups defined in
        an included sub-file that references it by name."""
        sub = tmp_path / "groups.dconf"
        sub.write_text(
            "[Proxy Group]\n"
            "Fast = select, JP, HK\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "#!include groups.dconf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+] JP = anytls" in main_out
        # The parent must reference the -v4 copy of the cascade-modified sub
        assert "#!include groups-v4.dconf" in main_out
        # The group is in groups-v4.dconf — JP must be removed from it
        sub_out = (tmp_path / "v4" / "groups-v4.dconf").read_text()
        assert "Fast = select, HK" in sub_out
        assert "JP" not in sub_out

    def test_deleted_proxy_cascades_empty_group_in_subfile(self, tmp_path):
        """If cascading empties a group in a sub-file, that group gets tagged."""
        sub = tmp_path / "groups.dconf"
        sub.write_text(
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "#!include groups.dconf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        sub_out = (tmp_path / "v4" / "groups-v4.dconf").read_text()
        assert "# [V5+ cascade] OnlyV5 = select" in sub_out


# --- T52: Indented #!include handling ---

class TestIndentedInclude:
    def test_indented_include_still_parsed(self, tmp_path):
        """#!include with leading whitespace must still be processed."""
        sub = tmp_path / "sub.conf"
        sub.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")

        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n  #!include sub.conf\n")

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "sub-v4.conf" in out
        assert (tmp_path / "v4" / "sub-v4.conf").exists()


# --- T53: include-other-group as a member source (N4) ---

class TestIncludeOtherGroup:
    def test_group_with_include_other_group_survives(self, tmp_path):
        """A group whose remaining supply is include-other-group=<alive> must not be cascade-commented."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "HY = hysteria2, 1.2.3.4, 443, password=pwd\n"
            "OK = trojan, 5.6.7.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Alive = select, OK\n"
            "Combo = url-test, HY, include-other-group=Alive\n"
            "\n"
            "[Rule]\n"
            "FINAL,Combo\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Combo = url-test, include-other-group=Alive" in out
        assert "# [V5+ cascade] Combo" not in out
        assert "FINAL,Combo" in out
        assert "# [V5+ cascade] FINAL,Combo" not in out

    def test_dead_include_other_group_removed_and_group_cascades(self, tmp_path):
        """include-other-group pointing at a cascade-deleted group is itself dead supply."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "HY = hysteria2, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, HY\n"
            "Wrap = select, include-other-group=OnlyV5\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] OnlyV5 = select" in out
        assert "# [V5+ cascade] Wrap = select" in out

    def test_has_effective_members_include_other_group(self):
        pgl = ProxyGroupLine("G", "select", [], [("include-other-group", "Alive")])
        assert has_effective_members(pgl, set(), set()) is True
        assert has_effective_members(pgl, {"Alive"}, set()) is False


# --- T54: v5+ rule types inside compound rules (N5) ---

class TestCompoundRuleV5Types:
    def test_domain_wildcard_inside_and_commented(self):
        result = convert("""
            [Rule]
            AND,((DOMAIN-WILDCARD,*bar*),(DEST-PORT,443)),DIRECT
        """)
        assert "# [V5+] AND,((DOMAIN-WILDCARD,*bar*),(DEST-PORT,443)),DIRECT" in result

    def test_hostname_type_inside_or_commented(self):
        result = convert("""
            [Rule]
            OR,((HOSTNAME-TYPE,IPv4),(DOMAIN,a.com)),Proxy
        """)
        assert "# [V5+] OR,((HOSTNAME-TYPE,IPv4),(DOMAIN,a.com)),Proxy" in result

    def test_plain_compound_rule_untouched(self):
        result = convert("""
            [Rule]
            AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),DIRECT
        """)
        assert "# [V5+]" not in result


# --- T55: trailing blank line serialization (N6) ---

class TestTrailingBlankLine:
    def test_pure_v4_with_trailing_blank_line_not_converted(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\nOK = trojan, 1.2.3.4, 443, password=x\n\n")
        result = convert_file(str(main), ConversionStats(), {str(main): None})
        assert result is None
        assert not (tmp_path / "v4" / "main-v4.conf").exists()

    def test_changed_file_keeps_trailing_blank_line(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\nHY = hysteria2, 1.2.3.4, 443, password=x\n\n")
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert out.endswith("\n\n")


# --- T56: quoted names containing commas (N11) ---

class TestQuotedCommaNames:
    def test_parse_group_member_with_comma(self):
        pgl = parse_proxy_group_line('G = select, "HK, Fast", Direct')
        assert pgl.members == ['"HK, Fast"', "Direct"]

    def test_roundtrip_quoted_comma_member(self):
        line = 'G = select, "HK, Fast", DIRECT'
        assert format_proxy_group_line(parse_proxy_group_line(line)) == line

    def test_rule_policy_with_comma(self):
        assert extract_rule_policy('DOMAIN,example.com,"HK, Fast"') == '"HK, Fast"'

    def test_cascade_deletes_quoted_comma_member(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            '"HK, Fast" = hysteria2, 1.2.3.4, 443, password=x\n'
            "OK = trojan, 5.6.7.8, 443, password=x\n"
            "\n"
            "[Proxy Group]\n"
            'G = select, "HK, Fast", OK\n'
            "\n"
            "[Rule]\n"
            'DOMAIN,example.com,"HK, Fast"\n'
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "G = select, OK" in out
        assert '# [V5+ cascade] DOMAIN,example.com,"HK, Fast"' in out


# --- T57: proxy names containing '#' (N12) ---

class TestHashInProxyName:
    def test_extract_type_with_hash_in_name(self):
        assert extract_proxy_type("Node #1 = hysteria2, host, 443, password=x") == "hysteria2"

    def test_commented_line_still_returns_none(self):
        assert extract_proxy_type("# US = hysteria2, 1.2.3.4, 443") is None

    def test_v5_proxy_with_hash_name_commented(self):
        result = convert("""
            [Proxy]
            Node #1 = hysteria2, host, 443, password=x
        """)
        assert "# [V5+] Node #1 = hysteria2" in result


# --- T58: commented v5+ section headers keep section attribution (K9) ---

class TestCommentedSectionAttribution:
    def test_compute_sections_recognizes_commented_v5_header(self):
        lines = ["[Proxy]", "OK = trojan, 1.2.3.4, 443", "# [V5+] [Port Forwarding]", "# [V5+] OK = tcp, 0.0.0.0:8080"]
        assert compute_sections(lines) == ["Proxy", "Proxy", "Port Forwarding", "Port Forwarding"]

    def test_pf_body_name_collision_does_not_cascade(self, tmp_path):
        """A [Port Forwarding] body line whose LHS collides with a live proxy name
        must not poison deleted_names."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "OK = trojan, 1.2.3.4, 443, password=x\n"
            "\n"
            "[Port Forwarding]\n"
            "OK = tcp, 0.0.0.0:8080, 1.2.3.4:80\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, OK\n"
            "\n"
            "[Rule]\n"
            "FINAL,G\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "G = select, OK" in out
        assert "# [V5+ cascade]" not in out
        assert "FINAL,G" in out


# --- T59: extract_rule_policy trailing options coverage (N31) ---

class TestRuleTrailingOptionsCoverage:
    def test_extended_matching(self):
        assert extract_rule_policy("DOMAIN,x.com,MyGroup,extended-matching") == "MyGroup"

    def test_pre_matching(self):
        assert extract_rule_policy("DOMAIN,x.com,MyGroup,pre-matching") == "MyGroup"


# --- T60: pre-existing deprecated backup protected (K3) ---

class TestBackupCollision:
    def test_old_deprecated_backup_trashed_not_overwritten(self, tmp_path):
        """A kept -deprecated backup must go to trash before the new rename,
        never be silently overwritten."""
        main = tmp_path / "out.conf"
        main.write_text("[General]\nudp-priority = true\n")
        (tmp_path / "v4").mkdir()
        old_backup = tmp_path / "v4" / "out-v4-deprecated.conf"
        old_backup.write_text("precious old backup")
        stale = tmp_path / "v4" / "out-v4.conf"
        stale.write_text("stale v4")

        with patch("converter.send2trash") as mock_trash:
            convert_file(str(main), ConversionStats(), {str(main): None})
            assert mock_trash.call_count == 1
            assert mock_trash.call_args[0][0] == str(old_backup)
        # new backup holds the stale v4 content
        assert old_backup.read_text() == "stale v4"


# --- T61: UTF-8 BOM handling (K4) ---

class TestBomHandling:
    def test_bom_managed_config_abandoned(self, tmp_path):
        main = tmp_path / "sub.conf"
        main.write_bytes(
            "﻿#!MANAGED-CONFIG https://x.com/a.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n".encode("utf-8")
        )
        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})
        assert result is None
        assert str(main) in stats.abandoned_files
        assert not (tmp_path / "v4" / "sub-v4.conf").exists()

    def test_bom_section_header_recognized(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_bytes(
            "﻿[Proxy]\nHY = hysteria2, 1.2.3.4, 443, password=pwd\n".encode("utf-8")
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+] HY = hysteria2" in out
        assert "﻿" not in out


# --- T62: old-layout stale -v4 detection (N7) ---

class TestOldLayoutStaleV4:
    def test_old_layout_stale_detected_on_abandon(self, tmp_path):
        main = tmp_path / "provider.conf"
        main.write_text(
            "#!MANAGED-CONFIG https://x.com/a.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        old_stale = tmp_path / "provider-v4.conf"  # pre-v4/-subdir layout
        old_stale.write_text("stale content")

        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(old_stale) in stats.stale_v4_files
        assert old_stale.exists()  # never auto-deleted


# --- T63: deprecated prompt answer handling (N13 / K7 / N28) ---

class TestDeprecatedPrompt:
    def _setup(self, tmp_path):
        main_conf = tmp_path / "out.conf"
        main_conf.write_text("[General]\nudp-priority = true\n")
        (tmp_path / "v4").mkdir()
        (tmp_path / "v4" / "out-v4.conf").write_text("old content")
        return main_conf

    def _run_main(self, monkeypatch, main_conf, answer_fn):
        import types
        from converter import main as converter_main
        monkeypatch.setattr("sys.argv", ["converter.py", str(main_conf)])
        monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: True))
        monkeypatch.setattr("builtins.input", answer_fn)
        with patch("converter.send2trash") as mock_trash:
            converter_main()
        return mock_trash

    def test_no_keeps_files(self, tmp_path, monkeypatch):
        """'no' must be treated as keep, not as consent."""
        main_conf = self._setup(tmp_path)
        mock_trash = self._run_main(monkeypatch, main_conf, lambda _: "no")
        assert mock_trash.call_count == 0
        assert (tmp_path / "v4" / "out-v4-deprecated.conf").exists()

    def test_enter_deletes_by_default(self, tmp_path, monkeypatch):
        main_conf = self._setup(tmp_path)
        mock_trash = self._run_main(monkeypatch, main_conf, lambda _: "")
        assert mock_trash.call_count == 1

    def test_n_keeps_files(self, tmp_path, monkeypatch):
        main_conf = self._setup(tmp_path)
        mock_trash = self._run_main(monkeypatch, main_conf, lambda _: "n")
        assert mock_trash.call_count == 0

    def test_eof_keeps_files_no_crash(self, tmp_path, monkeypatch):
        """Non-interactive stdin (cron/pipe) must not crash nor delete."""
        main_conf = self._setup(tmp_path)

        def raise_eof(_):
            raise EOFError

        mock_trash = self._run_main(monkeypatch, main_conf, raise_eof)
        assert mock_trash.call_count == 0
        assert (tmp_path / "v4" / "out-v4-deprecated.conf").exists()


# --- T64: unreadable / undecodable input (N14) ---

class TestUnreadableInput:
    def test_non_utf8_root_clean_error(self, tmp_path, capsys):
        main = tmp_path / "gbk.conf"
        main.write_bytes("[General]\n# 中文注释\n".encode("gbk"))
        with pytest.raises(SystemExit):
            convert_file(str(main), ConversionStats(), {str(main): None})
        assert "错误" in capsys.readouterr().err

    def test_unreadable_subfile_keeps_reference(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_bytes("SS = ss, 1.2.3.4, 443, encrypt-method=aes-256-gcm, password=x\n".encode("gbk") + b"\xff\xfe\xff")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\nHY = hysteria2, 1.2.3.4, 443, password=pwd\n#!include sub.conf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include sub.conf" in out  # original ref kept, no crash


# --- T65: directory input error message (N15) ---

class TestDirectoryInput:
    def test_directory_reports_not_a_file(self, tmp_path, capsys):
        with pytest.raises(SystemExit):
            convert_file(str(tmp_path), ConversionStats(), {})
        err = capsys.readouterr().err
        assert "目录" in err


# --- T66: cascade-only sub-file references rewritten (K1) ---

class TestCascadeOnlySubfileRefs:
    def test_include_ref_rewritten_for_cascade_only_change(self, tmp_path):
        """Sub-file whose ONLY change comes from cascade must still have the
        parent's #!include rewritten to its -v4 name."""
        sub = tmp_path / "groups.dconf"
        sub.write_text("[Proxy Group]\nFast = select, JP, HK\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "#!include groups.dconf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include groups-v4.dconf" in main_out
        assert "#!include groups.dconf" not in main_out
        assert (tmp_path / "v4" / "groups-v4.dconf").exists()

    def test_policy_path_ref_rewritten_for_cascade_only_change(self, tmp_path):
        plist = tmp_path / "plist.conf"
        plist.write_text("[Proxy Group]\nInner = select, JP, DIRECT\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, DIRECT, policy-path=plist.conf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=plist-v4.conf" in main_out
        assert "policy-path=plist.conf" not in main_out
        assert (tmp_path / "v4" / "plist-v4.conf").exists()


# --- T67: managed file with cascade-only change abandoned (K2) ---

class TestManagedCascadeOnlyAbandon:
    def test_managed_cascade_only_change_is_abandoned(self, tmp_path):
        mgroups = tmp_path / "mgroups.conf"
        mgroups.write_text(
            "#!MANAGED-CONFIG https://x.com/mgroups.conf interval=3600\n"
            "[Proxy Group]\nFast = select, JP\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n#!include mgroups.conf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(mgroups) in stats.abandoned_files
        assert not (tmp_path / "v4" / "mgroups-v4.conf").exists()
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text()
        # sole include entry pointed at the abandoned file → line cascade-commented
        assert "# [V5+ cascade] #!include mgroups.conf" in main_out


# --- T68: circular includes both rewritten (K5) ---

class TestCircularInclude:
    def test_mutual_includes_both_rewritten(self, tmp_path):
        a = tmp_path / "a.conf"
        a.write_text("[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n#!include b.conf\n")
        b = tmp_path / "b.conf"
        b.write_text("[Proxy]\nUS = hysteria2, 2.3.4.5, 443, password=pwd\n#!include a.conf\n")
        convert_file(str(a), ConversionStats(), {str(a): None})
        a_out = (tmp_path / "v4" / "a-v4.conf").read_text()
        b_out = (tmp_path / "v4" / "b-v4.conf").read_text()
        assert "#!include b-v4.conf" in a_out
        assert "#!include a-v4.conf" in b_out


# --- T69: orphan sub-file of abandoned managed config not emitted (N16) ---

class TestOrphanNotEmitted:
    def test_subfile_reachable_only_via_abandoned_not_emitted(self, tmp_path):
        inner = tmp_path / "inner.dconf"
        inner.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/managed.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n"
            "#!include inner.dconf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\nOK = trojan, 9.9.9.9, 443, password=pwd\n#!include managed.conf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        assert not (tmp_path / "v4" / "inner-v4.dconf").exists()
        assert not (tmp_path / "v4" / "managed-v4.conf").exists()


# --- T70: URL include entry with colliding basename survives (N3 / N27) ---

class TestUrlIncludeBasenameCollision:
    def test_url_entry_survives_abandoned_local_collision(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\nHY = hysteria2, 9.9.9.9, 443, password=pwd\n"
            "#!include https://cdn.example.com/sub.conf, sub.conf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include https://cdn.example.com/sub.conf" in out
        assert "# [V5+ cascade] #!include" not in out


# --- T71: policy-path tolerant matching (K10) ---

class TestPolicyPathTolerantMatch:
    def test_space_around_equals_discovered(self, tmp_path):
        sub = tmp_path / "nodes.conf"
        sub.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy Group]\nG = select, policy-path = nodes.conf\n")
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=nodes-v4.conf" in out
        assert (tmp_path / "v4" / "nodes-v4.conf").exists()

    def test_filename_with_space_discovered(self, tmp_path):
        sub = tmp_path / "my nodes.conf"
        sub.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy Group]\nG = select, policy-path=my nodes.conf\n")
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=my nodes-v4.conf" in out
        assert (tmp_path / "v4" / "my nodes-v4.conf").exists()


# --- T72: reverse cross-file cascade (N26) ---

class TestReverseCrossFileCascade:
    def test_subfile_proxy_deleted_cleans_main_group(self, tmp_path):
        sub = tmp_path / "proxies.dconf"
        sub.write_text("JP = anytls, 1.2.3.4, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "OK = trojan, 9.9.9.9, 443, password=pwd\n"
            "#!include proxies.dconf\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, JP, OK\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "G = select, OK" in out


# --- T73: include under [Rule] section propagates section (N29) ---

class TestIncludeUnderRuleSection:
    def test_headerless_rule_subfile_converted(self, tmp_path):
        sub = tmp_path / "rules.dconf"
        sub.write_text("HOSTNAME-TYPE,IPv4,Proxy\nDOMAIN-SUFFIX,example.com,DIRECT\n")
        main = tmp_path / "main.conf"
        main.write_text("[Rule]\n#!include rules.dconf\n")
        convert_file(str(main), ConversionStats(), {str(main): None})
        sub_out = (tmp_path / "v4" / "rules-v4.dconf").read_text()
        assert "# [V5+] HOSTNAME-TYPE,IPv4,Proxy" in sub_out
        assert "DOMAIN-SUFFIX,example.com,DIRECT" in sub_out


# --- T74: second run idempotent after cascade (N30) ---

class TestCascadeIdempotency:
    def test_second_run_no_churn(self, tmp_path):
        sub = tmp_path / "groups.dconf"
        sub.write_text("[Proxy Group]\nFast = select, JP, HK\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "#!include groups.dconf\n"
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        stats2 = ConversionStats()
        convert_file(str(main), stats2, {str(main): None})
        assert stats2.files_processed == []
        assert stats2.deprecated_files == []
        assert not (tmp_path / "v4" / "main-v4-deprecated.conf").exists()
        assert not (tmp_path / "v4" / "groups-v4-deprecated.dconf").exists()


# --- T75: stats reconciled with emit decisions (K6 / K8 / N18) ---

class TestStatsReconciliation:
    def test_abandoned_file_edits_purged_from_stats(self, tmp_path):
        """Edits recorded for a later-abandoned managed file are discarded and
        must not appear in the summary nor inflate the counters."""
        sub = tmp_path / "work.dconf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/work.dconf interval=3600\n"
            "[Proxy]\n"
            "N1 = hysteria2, 1.2.3.4, 443, password=pwd\n"
            "N2 = snell, 5.6.7.8, 443, psk=pwd, version=5\n"
        )
        main = tmp_path / "main.conf"
        main.write_text("[General]\nudp-priority = true\n\n[Proxy]\n#!include work.dconf\n")
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        changed_files = {c[0] for c in stats.changes}
        assert "work.dconf" not in changed_files
        # counted: main's udp-priority (1) + cascade-commented include line (1)
        assert stats.lines_commented == 2
        assert stats.params_modified == 0

    def test_cascade_edits_recorded_in_changes(self, tmp_path):
        """Cascade cleanups must appear in the per-file change detail."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "OnlyV5 = select, JP\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,foo.com,OnlyV5\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        actions = [(c[3], c[4]) for c in stats.changes]
        assert ("级联注释", "OnlyV5") in actions
        assert any(a == "级联注释" and "DOMAIN,foo.com,OnlyV5" in d for a, d in actions)

    def test_orphan_file_edits_purged(self, tmp_path):
        """Edits for an unreachable (orphan) sub-file are discarded too."""
        inner = tmp_path / "inner.dconf"
        inner.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n"
            "#!include inner.dconf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\nOK = trojan, 9.9.9.9, 443, password=pwd\n#!include managed.conf\n")
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        changed_files = {c[0] for c in stats.changes}
        assert "inner.dconf" not in changed_files
        assert "managed.conf" not in changed_files


# --- T76: managed file dirtied only by reference rewrite is abandoned (R1F1) ---

class TestManagedRefRewriteAbandon:
    def test_managed_root_with_changed_sub_abandoned(self, tmp_path):
        """A managed config whose ONLY change would be an include rewrite
        (its sub-file needs conversion) must be abandoned, never emitted."""
        sub = tmp_path / "sub.dconf"
        sub.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n#!include sub.dconf\n"
        )
        stats = ConversionStats()
        result = convert_file(str(managed), stats, {str(managed): None})
        assert result is None
        assert str(managed) in stats.abandoned_files
        assert not (tmp_path / "v4" / "managed-v4.conf").exists()
        # sub only reachable via the abandoned root → no orphan output
        assert not (tmp_path / "v4" / "sub-v4.dconf").exists()

    def test_parent_strips_ref_to_transitively_dirty_managed(self, tmp_path):
        """main → managed (clean itself) → sub (v5+): managed is abandoned,
        main's include entry for it is cleaned up."""
        sub = tmp_path / "sub.dconf"
        sub.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n#!include sub.dconf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\nOK = trojan, 9.9.9.9, 443, password=pwd\n#!include managed.conf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        assert not (tmp_path / "v4" / "managed-v4.conf").exists()
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] #!include managed.conf" in out


# --- T77: every line-level cascade mutation reaches per-file detail (R1F2) ---

class TestCascadeDetailCompleteness:
    def test_surviving_group_member_removal_recorded(self, tmp_path):
        sub = tmp_path / "groups.dconf"
        sub.write_text("[Proxy Group]\nFast = select, JP, HK\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "#!include groups.dconf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert any(
            c[0] == "groups.dconf" and c[3] == "级联移除成员" and "JP" in c[4]
            for c in stats.changes
        )

    def test_include_rewrite_recorded(self, tmp_path):
        sub = tmp_path / "groups.dconf"
        sub.write_text("[Proxy Group]\nFast = select, JP, HK\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "HK = trojan, 5.6.7.8, 443, password=pwd\n"
            "#!include groups.dconf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert any(
            c[0] == "main.conf" and c[3] == "引用改写" and "groups-v4.dconf" in c[4]
            for c in stats.changes
        )

    def test_partial_include_strip_recorded(self, tmp_path):
        sub1 = tmp_path / "sub1.conf"
        sub1.write_text(
            "#!MANAGED-CONFIG https://x.com/sub1.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        other = tmp_path / "other.conf"
        other.write_text("HK = trojan, 5.6.7.8, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include sub1.conf, other.conf\n")
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert any(
            c[0] == "main.conf" and c[3] == "移除 include 条目" and "sub1.conf" in c[4]
            for c in stats.changes
        )

    def test_partial_policy_path_strip_recorded(self, tmp_path):
        sub = tmp_path / "sub.conf"
        sub.write_text(
            "#!MANAGED-CONFIG https://x.com/sub.conf interval=3600\n"
            "[Proxy]\nJP = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "#!include sub.conf\n"
            "[Proxy Group]\n"
            "G = select, DIRECT, policy-path=sub.conf\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert any(
            c[0] == "main.conf" and c[3] == "移除 policy-path" and "sub.conf" in c[4]
            for c in stats.changes
        )


# --- T78: quoted member names never treated as policy-path (R1F3) ---

class TestQuotedMemberNotPolicyPath:
    def test_quoted_member_containing_policy_path_untouched(self, tmp_path):
        """A quoted member whose NAME contains 'policy-path=' must not be
        treated as a reference: no discovery, no rewrite, no output."""
        nodes = tmp_path / "nodes.conf"
        nodes.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            'G = select, "policy-path=nodes.conf, Fast", DIRECT\n'
        )
        stats = ConversionStats()
        result = convert_file(str(main), stats, {str(main): None})
        assert result is None
        assert not (tmp_path / "v4").exists()

    def test_real_policy_path_option_still_rewritten(self, tmp_path):
        nodes = tmp_path / "nodes.conf"
        nodes.write_text("HY = hysteria2, 1.2.3.4, 443, password=pwd\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            'G = select, "policy-path=decoy.conf, Fast", policy-path=nodes.conf\n'
        )
        convert_file(str(main), ConversionStats(), {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "policy-path=nodes-v4.conf" in out
        assert '"policy-path=decoy.conf, Fast"' in out  # member name intact


# --- T79: non-TTY stdin never consents to deletion (R1F4) ---

class TestNonInteractiveStdin:
    def test_non_tty_blank_line_keeps_files(self, tmp_path, monkeypatch):
        """A pipe containing a blank line must NOT count as default-confirm."""
        import types
        main_conf = tmp_path / "out.conf"
        main_conf.write_text("[General]\nudp-priority = true\n")
        (tmp_path / "v4").mkdir()
        (tmp_path / "v4" / "out-v4.conf").write_text("old content")

        from converter import main as converter_main
        monkeypatch.setattr("sys.argv", ["converter.py", str(main_conf)])
        monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: False))
        monkeypatch.setattr("builtins.input", lambda _: "")  # blank line in pipe
        with patch("converter.send2trash") as mock_trash:
            converter_main()
        assert mock_trash.call_count == 0
        assert (tmp_path / "v4" / "out-v4-deprecated.conf").exists()


# --- T80: unreachable subtree names enter the deletion closure (R2F1) ---

class TestUnreachableSubtreeNames:
    def test_orphan_subfile_names_cascade_deleted(self, tmp_path):
        """Names defined only in a sub-file that becomes unreachable (its sole
        parent is an abandoned managed config) must cascade-delete references
        in the emitted output."""
        inner = tmp_path / "inner.dconf"
        inner.write_text("X = trojan, 1.2.3.4, 443, password=pwd\n")
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 5.6.7.8, 443, password=pwd\n"
            "#!include inner.dconf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "OK = trojan, 9.9.9.9, 443, password=pwd\n"
            "#!include managed.conf\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, X, OK\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,foo.com,X\n"
            "FINAL,G\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        assert not (tmp_path / "v4" / "inner-v4.dconf").exists()
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "G = select, OK" in out
        assert "# [V5+ cascade] DOMAIN,foo.com,X" in out
        assert "FINAL,G" in out  # G survives via OK

    def test_shared_subfile_directly_referenced_kept(self, tmp_path):
        """A sub-file reachable BOTH via an abandoned managed config AND via a
        direct root include stays live: its names must not be withdrawn."""
        inner = tmp_path / "inner.dconf"
        inner.write_text("X = trojan, 1.2.3.4, 443, password=pwd\n")
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 5.6.7.8, 443, password=pwd\n"
            "#!include inner.dconf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "OK = trojan, 9.9.9.9, 443, password=pwd\n"
            "#!include managed.conf, inner.dconf\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, X, OK\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "#!include inner-v4.dconf" in out   # kept, managed entry removed
        assert (tmp_path / "v4" / "inner-v4.dconf").exists()
        assert "G = select, X, OK" in out       # X alive — untouched
        assert "# [V5+ cascade]" not in out


# --- T74: Name collision between root config and abandoned managed config ---

class TestAbandonedNameCollision:
    def test_root_group_survives_same_name_in_abandoned_file(self, tmp_path):
        """A group name defined in BOTH the root config and an abandoned managed
        config still exists in the output — the root's own definition survives.
        Withdrawing the abandoned file's names must not kill references to the
        root's live, same-named group."""
        managed = tmp_path / "airport.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/a.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Proxy = select, JP\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include airport.conf\n"
            "OK = trojan, 9.9.9.9, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Proxy = select, OK, policy-path=airport.conf\n"
            'AI = select, "Proxy", OK\n'
            "\n"
            "[Rule]\n"
            'FINAL,"Proxy"\n'
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Proxy = select, OK" in out        # policy-path stripped, group lives
        assert 'AI = select, "Proxy", OK' in out  # member NOT withdrawn
        assert 'FINAL,"Proxy"' in out             # rule NOT cascade-commented

    def test_root_proxy_survives_same_name_in_abandoned_file(self, tmp_path):
        """Same collision on the [Proxy] namespace: a node name defined in both
        the root and an abandoned managed config stays alive."""
        managed = tmp_path / "airport.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/a.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "KR = anytls, 5.6.7.8, 443, password=pwd\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include airport.conf\n"
            "JP = trojan, 9.9.9.9, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, JP, KR\n"
            "\n"
            "[Rule]\n"
            "FINAL,JP\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "G = select, JP" in out   # KR withdrawn, JP kept
        assert "FINAL,JP" in out

    def test_policy_path_groups_are_not_live_definitions(self, tmp_path):
        """A file referenced only via policy-path contributes its [Proxy]
        section, NOT its [Proxy Group] definitions — Surge imports only the
        proxy section from such a file. Its group names must therefore not
        shield a same-named group that died with an abandoned file."""
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, JP\n"
        )
        nodes = tmp_path / "nodes.conf"
        nodes.write_text(
            "[Proxy]\n"
            "OKNODE = trojan, 8.8.8.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, OKNODE\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include managed.conf\n"
            "OK = trojan, 9.9.9.9, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Pool = select, policy-path=nodes.conf\n"
            "Wrap = select, G, DIRECT\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,example.com,G\n"
            "FINAL,Wrap\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Wrap = select, DIRECT" in out
        assert "# [V5+ cascade] DOMAIN,example.com,G" in out
        assert "FINAL,Wrap" in out

    def test_included_file_groups_stay_live(self, tmp_path):
        """Counterpart: a file pulled in by #!include IS textually merged, so
        its group definitions do shield the same name."""
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "JP = anytls, 1.2.3.4, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, JP\n"
        )
        nodes = tmp_path / "nodes.conf"
        nodes.write_text(
            "[Proxy]\n"
            "OKNODE = trojan, 8.8.8.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "G = select, OKNODE\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include managed.conf, nodes.conf\n"
            "OK = trojan, 9.9.9.9, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Wrap = select, G, DIRECT\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,example.com,G\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Wrap = select, G, DIRECT" in out
        assert "DOMAIN,example.com,G" in out
        assert "# [V5+ cascade]" not in out.split("[Rule]")[1]

    def test_policy_path_chain_does_not_carry_names(self, tmp_path):
        """Surge takes only [Proxy] from a policy-path file, so that file's
        [Proxy Group] section — and any policy-path hanging off it — is never
        loaded. Names defined one level deeper must not count as live."""
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "X = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        (tmp_path / "inner.conf").write_text(
            "[Proxy]\n"
            "X = trojan, 7.7.7.7, 443, password=pwd\n"
        )
        (tmp_path / "outer.conf").write_text(
            "[Proxy]\n"
            "OK = trojan, 8.8.8.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Hidden = select, policy-path=inner.conf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include managed.conf\n"
            "BASE = trojan, 9.9.9.9, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Pool = select, policy-path=outer.conf\n"
            "Wrap = select, X, DIRECT\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,example.com,X\n"
            "FINAL,Wrap\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Wrap = select, DIRECT" in out
        assert "# [V5+ cascade] DOMAIN,example.com,X" in out

    def test_deep_file_also_included_by_root_stays_live(self, tmp_path):
        """Counterpart: the same deep file ALSO pulled in by a root #!include
        is genuinely loaded, so its names keep shielding."""
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://x.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "X = anytls, 1.2.3.4, 443, password=pwd\n"
        )
        (tmp_path / "inner.conf").write_text(
            "[Proxy]\n"
            "X = trojan, 7.7.7.7, 443, password=pwd\n"
        )
        (tmp_path / "outer.conf").write_text(
            "[Proxy]\n"
            "OK = trojan, 8.8.8.8, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Hidden = select, policy-path=inner.conf\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include managed.conf, inner.conf\n"
            "BASE = trojan, 9.9.9.9, 443, password=pwd\n"
            "\n"
            "[Proxy Group]\n"
            "Pool = select, policy-path=outer.conf\n"
            "Wrap = select, X, DIRECT\n"
            "\n"
            "[Rule]\n"
            "DOMAIN,example.com,X\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        assert str(managed) in stats.abandoned_files
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Wrap = select, X, DIRECT" in out
        assert "DOMAIN,example.com,X" in out


# --- T70: commented-out nodes get the same transforms as live ones ---

class TestCommentedProxyConversion:
    """A node the user commented out must still be v4-valid in the v4 copy,
    so uncommenting it there works. Comments never dirty a file by themselves."""

    def _run(self, tmp_path, proxy_lines, extra_live="LIVE = snell, example.com, 443, psk=test, version=5"):
        sub = tmp_path / "nodes.dconf"
        sub.write_text("\n".join(proxy_lines + [extra_live]) + "\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include nodes.dconf\n")
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None})
        out = (tmp_path / "v4" / "nodes-v4.dconf").read_text().splitlines()
        return out, stats

    def test_commented_snell_v5_becomes_v4(self, tmp_path):
        out, stats = self._run(tmp_path, [
            "# OFF = snell, example.com, 443, psk=test, version=5, reuse=true",
        ])
        assert out[0] == "# OFF = snell, example.com, 443, psk=test, version=4, reuse=true"
        assert out[1] == "LIVE = snell, example.com, 443, psk=test, version=4"
        assert any(c[3] == "version=5 → version=4" and c[4] == "OFF" for c in stats.changes)

    def test_prefix_variants_preserved(self, tmp_path):
        out, _ = self._run(tmp_path, [
            "#OFF1 = snell, example.com, 443, psk=test, version=5",
            "##  OFF2 = snell, example.com, 443, psk=test, version=5",
            "  # # OFF3 = snell, example.com, 443, psk=test, version=5",
            "// OFF4 = snell, example.com, 443, psk=test, version=5",
            "; OFF5 = snell, example.com, 443, psk=test, version=5",
        ])
        assert out[0] == "#OFF1 = snell, example.com, 443, psk=test, version=4"
        assert out[1] == "##  OFF2 = snell, example.com, 443, psk=test, version=4"
        assert out[2] == "  # # OFF3 = snell, example.com, 443, psk=test, version=4"
        assert out[3] == "// OFF4 = snell, example.com, 443, psk=test, version=4"
        assert out[4] == "; OFF5 = snell, example.com, 443, psk=test, version=4"

    def test_other_param_transforms_apply(self, tmp_path):
        out, _ = self._run(tmp_path, [
            "# T = trojan, example.com, 443, password=test, shadow-tls-version=3, ecn=true",
        ])
        assert out[0] == "# T = trojan, example.com, 443, password=test, shadow-tls-version=2"

    def test_free_form_comments_verbatim(self, tmp_path):
        notes = [
            "# 说明：snell version=5 要改成 version=4",
            "# shadow-tls-version=3, ecn=true 是 v5 参数",
            "# note = snell, see docs, version=5",
            "# X = snell, example.com, abc, version=5",
            "# X = snell, example.com, 443, psk test, version=5",
            "# X = wireguard, section-name=test, version=5",
            "#",
            "#!include other.dconf",
        ]
        out, _ = self._run(tmp_path, notes)
        assert out[:len(notes)] == notes

    def test_commented_v5plus_type_not_double_commented(self, tmp_path):
        lines = [
            "# AT = anytls, example.com, 443, password=test",
            "; HY = hysteria2, example.com, 443, password=test, port-hopping=1-2, ecn=true",
        ]
        out, stats = self._run(tmp_path, lines)
        assert out[:2] == lines
        assert stats.lines_commented == 0

    def test_live_nodes_unchanged_behavior(self, tmp_path):
        out, _ = self._run(tmp_path, [
            "AT = anytls, example.com, 443, password=test",
            "T = trojan, example.com, 443, password=test, ecn=true",
        ])
        assert out[0] == "# [V5+] AT = anytls, example.com, 443, password=test"
        assert out[1] == "T = trojan, example.com, 443, password=test"
        assert out[2] == "LIVE = snell, example.com, 443, psk=test, version=4"

    def test_comment_alone_does_not_trigger_output(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "# OFF = snell, example.com, 443, psk=test, version=5\n"
            "// OFF2 = snell, example.com, 443, psk=test, version=5\n"
            "ON = snell, example.com, 443, psk=test, version=4\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is None
        assert not (tmp_path / "v4").exists()
        assert stats.changes == []

    def test_comment_alone_does_not_abandon_managed(self, tmp_path):
        managed = tmp_path / "managed.conf"
        managed.write_text(
            "#!MANAGED-CONFIG https://example.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "# OFF = snell, example.com, 443, psk=test, version=5\n"
            "ON = trojan, example.com, 443, password=test\n"
        )
        stats = ConversionStats()
        assert convert_file(str(managed), stats, {str(managed): None}) is None
        assert stats.abandoned_files == []


# --- T81: v5+ only rule options stripped, rule kept ---

class TestV5OnlyRuleOptions:
    def test_rule_set_extended_matching_removed(self):
        result = convert("""
            [Rule]
            RULE-SET,https://example.com/ad.list,REJECT-NO-DROP,extended-matching
        """)
        assert result.splitlines()[1] == "RULE-SET,https://example.com/ad.list,REJECT-NO-DROP"

    def test_pre_matching_removed(self):
        result = convert("""
            [Rule]
            DOMAIN-SET,https://example.com/ad.txt,REJECT,pre-matching
        """)
        assert result.splitlines()[1] == "DOMAIN-SET,https://example.com/ad.txt,REJECT"

    def test_both_removed(self):
        result = convert("""
            [Rule]
            DOMAIN-SUFFIX,example.com,REJECT,extended-matching,pre-matching
        """)
        assert result.splitlines()[1] == "DOMAIN-SUFFIX,example.com,REJECT"

    def test_other_options_kept(self):
        result = convert("""
            [Rule]
            RULE-SET,https://example.com/cn.list,DIRECT,extended-matching,no-resolve
            URL-REGEX,^https?://a\\.com/,Proxy,pre-matching,dns-failed
        """)
        lines = result.splitlines()
        assert lines[1] == "RULE-SET,https://example.com/cn.list,DIRECT,no-resolve"
        assert lines[2] == "URL-REGEX,^https?://a\\.com/,Proxy,dns-failed"

    def test_indent_preserved(self):
        result = convert("""
            [Rule]
            DOMAIN,a.com,DIRECT
              DOMAIN,b.com,DIRECT,extended-matching
        """)
        assert result.splitlines()[2] == "  DOMAIN,b.com,DIRECT"

    def test_criteria_value_not_touched(self):
        """Only options after the policy are stripped, never the matched value."""
        result = convert("""
            [Rule]
            DOMAIN-KEYWORD,pre-matching,DIRECT
        """)
        assert result.splitlines()[1] == "DOMAIN-KEYWORD,pre-matching,DIRECT"

    def test_commented_rule_unchanged(self):
        result = convert("""
            [Rule]
            # RULE-SET,https://example.com/ad.list,REJECT-NO-DROP,extended-matching
        """)
        assert result.splitlines()[1] == "# RULE-SET,https://example.com/ad.list,REJECT-NO-DROP,extended-matching"

    def test_plain_rules_unchanged(self):
        stats = ConversionStats()
        result = convert("""
            [Rule]
            RULE-SET,https://example.com/ad.list,REJECT-NO-DROP
            IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
            FINAL,Proxy,dns-failed
        """, stats=stats)
        assert result.splitlines()[1:] == [
            "RULE-SET,https://example.com/ad.list,REJECT-NO-DROP",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "FINAL,Proxy,dns-failed",
        ]
        assert stats.changes == []
        assert stats.params_modified == 0

    def test_change_recorded(self):
        stats = ConversionStats()
        convert("""
            [Rule]
            DOMAIN,a.com,DIRECT,extended-matching,pre-matching
        """, stats=stats, filename="test.conf")
        assert stats.params_modified == 2
        assert stats.lines_commented == 0
        assert [(c[1], c[2], c[3], c[4]) for c in stats.changes] == [
            (2, "Rule", "移除参数", "extended-matching (DOMAIN,a.com,DIRECT)"),
            (2, "Rule", "移除参数", "pre-matching (DOMAIN,a.com,DIRECT)"),
        ]


# --- T80: optional snell legacy override (extra v4-compatible server instance) ---

class TestSnellLegacyOverride:
    PSK = "FAKE-LEGACY-PSK-0000"
    HOST = "legacy.fake.example"
    V6 = "S6 = snell,  v6.fake.example , 6000 ,psk = FAKE-V6-PSK,  version = 6, tfo=true"

    def _run(self, tmp_path, nodes_text, legacy, nodes_name="nodes.dconf"):
        (tmp_path / nodes_name).write_text(nodes_text)
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            f"#!include {nodes_name}\n"
            "[Proxy Group]\n"
            "G6 = select, S6\n"
            "[Rule]\n"
            "DOMAIN,a.com,G6\n"
        )
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None}, snell_legacy=legacy)
        stem, ext = nodes_name.rsplit(".", 1)
        nodes_out = (tmp_path / "v4" / f"{stem}-v4.{ext}").read_text().splitlines()
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text().splitlines()
        return nodes_out, main_out, stats

    def test_all_fields_replaced_rest_verbatim(self, tmp_path):
        legacy = {"nodes.dconf": {"server": self.HOST, "port": "7000", "psk": self.PSK}}
        nodes, main, stats = self._run(tmp_path, self.V6 + "\n", legacy)
        assert nodes[0] == (
            f"S6 = snell,  {self.HOST} , 7000 ,psk = {self.PSK},  version = 4, tfo=true")
        assert "G6 = select, S6" in main
        assert "DOMAIN,a.com,G6" in main
        assert stats.lines_commented == 0
        logged = repr(stats.changes)
        assert self.PSK not in logged and self.HOST not in logged

    @pytest.mark.parametrize("key, value, expected", [
        ("server", "legacy.fake.example",
         "S6 = snell,  legacy.fake.example , 6000 ,psk = FAKE-V6-PSK,  version = 4, tfo=true"),
        ("port", "7000",
         "S6 = snell,  v6.fake.example , 7000 ,psk = FAKE-V6-PSK,  version = 4, tfo=true"),
        ("psk", "FAKE-LEGACY-PSK-0000",
         "S6 = snell,  v6.fake.example , 6000 ,psk = FAKE-LEGACY-PSK-0000,  version = 4, tfo=true"),
    ])
    def test_single_field(self, tmp_path, key, value, expected):
        nodes, _, _ = self._run(tmp_path, self.V6 + "\n", {"nodes.dconf": {key: value}})
        assert nodes[0] == expected

    def test_partial_keys(self, tmp_path):
        legacy = {"nodes.dconf": {"port": "7000", "psk": self.PSK}}
        nodes, _, _ = self._run(tmp_path, self.V6 + "\n", legacy)
        assert nodes[0] == (
            f"S6 = snell,  v6.fake.example , 7000 ,psk = {self.PSK},  version = 4, tfo=true")

    def test_rewritten_line_gets_normal_v4_transforms(self, tmp_path):
        line = "S6 = snell, h.example, 6000, psk=x, version=6, shadow-tls-version=3, ecn=true\n"
        nodes, _, _ = self._run(tmp_path, line, {"nodes.dconf": {"port": "7000"}})
        assert nodes[0] == "S6 = snell, h.example, 7000, psk=x, version=4, shadow-tls-version=2"

    @pytest.mark.parametrize("line, expected", [
        ("S6 = snell, h.example, 6000, psk=x, version=6, mode=unshaped, tfo=true",
         "S6 = snell, h.example, 7000, psk=x, version=4, tfo=true"),
        ("S6 = snell, h.example, 6000, psk=x, mode = default, version=6",
         "S6 = snell, h.example, 7000, psk=x, version=4"),
    ])
    def test_v6_only_mode_removed(self, tmp_path, line, expected):
        # Surge rejects the whole line otherwise: "Snell mode requires v6."
        nodes, main, stats = self._run(tmp_path, line + "\n", {"nodes.dconf": {"port": "7000"}})
        assert nodes[0] == expected
        assert "G6 = select, S6" in main
        assert any("mode (S6)" in repr(c) for c in stats.changes)

    def test_mode_kept_on_nodes_without_legacy_instance(self, tmp_path):
        line = "S6 = snell, h.example, 6000, psk=x, version=6, mode=unshaped"
        nodes, _, _ = self._run(tmp_path, line + "\n", {"other.dconf": {"port": "7000"}})
        assert nodes[0] == "# [V5+] " + line

    def test_unmatched_file_still_commented_and_cascades(self, tmp_path):
        legacy = {"other.dconf": {"port": "7000", "psk": self.PSK}}
        nodes, main, _ = self._run(tmp_path, self.V6 + "\n", legacy)
        assert nodes[0] == "# [V5+] " + self.V6
        assert any(l.startswith("# [V5+ cascade] G6 = select") for l in main)
        assert "# [V5+ cascade] DOMAIN,a.com,G6" in main

    def test_commented_v6_and_v5_and_other_types(self, tmp_path):
        text = (
            "# OFF = snell, 1.2.3.4, 6000, psk=FAKE-OFF, version=6\n"
            "S5 = snell, 5.6.7.8, 5000, psk=FAKE-V5, version=5\n"
            "HY = hysteria2, 9.9.9.9, 443, password=FAKE-HY\n"
            + self.V6 + "\n"
        )
        nodes, _, _ = self._run(tmp_path, text, {"nodes.dconf": {"port": "7000"}})
        assert nodes[0] == "# OFF = snell, 1.2.3.4, 6000, psk=FAKE-OFF, version=6"
        assert nodes[1] == "S5 = snell, 5.6.7.8, 5000, psk=FAKE-V5, version=4"
        assert nodes[2] == "# [V5+] HY = hysteria2, 9.9.9.9, 443, password=FAKE-HY"
        assert ", 7000 ," in nodes[3]

    def test_no_override_matches_default_behaviour(self, tmp_path):
        plain_dir, legacy_dir = tmp_path / "a", tmp_path / "b"
        plain_dir.mkdir(), legacy_dir.mkdir()
        assert (self._run(plain_dir, self.V6 + "\n", None)[:2]
                == self._run(legacy_dir, self.V6 + "\n", {})[:2])
        nodes, _, _ = self._run(plain_dir, self.V6 + "\n", None)
        assert nodes[0] == "# [V5+] " + self.V6


# --- T81: snell legacy override limited to listed backend servers ---

class TestSnellLegacyServers:
    PSK = "FAKE-LEGACY-PSK-0000"
    LISTED = "S6 = snell, listed.fake.example, 6000, psk=FAKE-V6-PSK, version=6"
    OTHER = "R6 = snell, relay.fake.example, 6000, psk=FAKE-V6-PSK, version=6"

    def _run(self, tmp_path, fields):
        tmp_path.mkdir(parents=True, exist_ok=True)
        (tmp_path / "nodes.dconf").write_text(self.LISTED + "\n" + self.OTHER + "\n")
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include nodes.dconf\n"
            "[Proxy Group]\n"
            "GL = select, S6\n"
            "GR = select, R6\n"
            "GB = select, S6, R6\n"
            "[Rule]\n"
            "DOMAIN,l.com,GL\n"
            "DOMAIN,r.com,GR\n"
        )
        legacy = None if fields is None else {"nodes.dconf": fields}
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None}, snell_legacy=legacy)
        nodes = (tmp_path / "v4" / "nodes-v4.dconf").read_text().splitlines()
        main_out = (tmp_path / "v4" / "main-v4.conf").read_text().splitlines()
        return nodes, main_out, stats

    def _fields(self, servers, **extra):
        return {"port": "7000", "psk": self.PSK, "servers": servers, **extra}

    def test_only_listed_server_rewritten_rest_commented_and_cascades(self, tmp_path):
        nodes, main, stats = self._run(tmp_path, self._fields("listed.fake.example"))
        assert nodes[0] == f"S6 = snell, listed.fake.example, 7000, psk={self.PSK}, version=4"
        assert nodes[1] == "# [V5+] " + self.OTHER
        assert "GL = select, S6" in main
        assert "DOMAIN,l.com,GL" in main
        assert any(l.startswith("# [V5+ cascade] GR = select") for l in main)
        assert "# [V5+ cascade] DOMAIN,r.com,GR" in main
        assert "GB = select, S6" in main
        assert stats.lines_commented >= 1

    def test_unlisted_nodes_same_as_no_override(self, tmp_path):
        listed_none = self._run(tmp_path / "a", self._fields("nothing.fake.example"))
        no_override = self._run(tmp_path / "b", None)
        assert listed_none[:2] == no_override[:2]

    def test_whitespace_separated_list(self, tmp_path):
        servers = "x.fake.example   relay.fake.example\tlisted.fake.example"
        nodes, _, _ = self._run(tmp_path, self._fields(servers))
        assert ", 7000," in nodes[0] and ", 7000," in nodes[1]

    @pytest.mark.parametrize("servers", [
        "listed.fake.exampl", "listed.fake.example.org", "LISTED.fake.example",
    ])
    def test_literal_exact_match(self, tmp_path, servers):
        nodes, _, _ = self._run(tmp_path, self._fields(servers))
        assert nodes[0] == "# [V5+] " + self.LISTED

    def test_matches_original_server_when_server_overridden(self, tmp_path):
        fields = self._fields("listed.fake.example", server="legacy.fake.example")
        nodes, _, _ = self._run(tmp_path, fields)
        assert nodes[0] == f"S6 = snell, legacy.fake.example, 7000, psk={self.PSK}, version=4"
        assert nodes[1] == "# [V5+] " + self.OTHER

    def test_log_has_no_server_values(self, tmp_path):
        _, _, stats = self._run(tmp_path, self._fields("listed.fake.example"))
        logged = repr(stats.changes)
        assert "servers" not in logged
        assert "旧版实例: port, psk" in logged
        for secret in (self.PSK, "listed.fake.example", "relay.fake.example"):
            assert secret not in logged

    def test_load_accepts_servers(self, tmp_path):
        from converter import load_snell_legacy
        f = tmp_path / "o.ini"
        f.write_text("[n.dconf]\nport = 7000\nservers = a.fake.example b.fake.example\n")
        f.chmod(0o600)
        assert load_snell_legacy(str(f)) == {
            "n.dconf": {"port": "7000", "servers": "a.fake.example b.fake.example"}}

    @pytest.mark.parametrize("text", [
        "[n.dconf]\nservers = secret.fake.example\n",                  # no field to override
        "[n.dconf]\nport = 7000\nservers = secret.fake.example,x\n",   # comma
        "[n.dconf]\nport = 7000\nservers =\n",                         # empty
    ])
    def test_load_rejects_bad_servers_without_echo(self, tmp_path, capsys, text):
        from converter import load_snell_legacy
        f = tmp_path / "o.ini"
        f.write_text(text)
        f.chmod(0o600)
        with pytest.raises(SystemExit) as exc:
            load_snell_legacy(str(f))
        captured = capsys.readouterr()
        assert "secret.fake.example" not in str(exc.value) + captured.out + captured.err


# --- T82: servers entries may pin a port (host:port, [IPv6]:port) ---

class TestSnellLegacyServerPort:
    PSK = "FAKE-LEGACY-PSK-0000"
    A = "A6 = snell, node-a.example.net, 1234, psk=FAKE-V6-PSK, version=6"
    B = "B6 = snell, node-a.example.net, 5678, psk=FAKE-V6-PSK, version=6"
    V6 = "C6 = snell, 2001:db8::1, 1234, psk=FAKE-V6-PSK, version=6"

    def _run(self, tmp_path, servers):
        (tmp_path / "work-vps.dconf").write_text("\n".join([self.A, self.B, self.V6]) + "\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include work-vps.dconf\n")
        legacy = {"work-vps.dconf": {"port": "4321", "psk": self.PSK, "servers": servers}}
        stats = ConversionStats()
        convert_file(str(main), stats, {str(main): None}, snell_legacy=legacy)
        return (tmp_path / "v4" / "work-vps-v4.dconf").read_text().splitlines(), stats

    def _legacy(self, line):
        return line.replace(", 1234,", ", 4321,").replace(", 5678,", ", 4321,").replace(
            "FAKE-V6-PSK", self.PSK).replace("version=6", "version=4")

    def test_host_port_matches_only_that_port(self, tmp_path):
        nodes, _ = self._run(tmp_path, "node-a.example.net:1234")
        assert nodes == [self._legacy(self.A), "# [V5+] " + self.B, "# [V5+] " + self.V6]

    def test_bare_host_still_matches_any_port(self, tmp_path):
        nodes, _ = self._run(tmp_path, "node-a.example.net")
        assert nodes[:2] == [self._legacy(self.A), self._legacy(self.B)]

    def test_mixed_entries(self, tmp_path):
        nodes, _ = self._run(tmp_path, "node-a.example.net:5678 [2001:db8::1]:1234")
        assert nodes == ["# [V5+] " + self.A, self._legacy(self.B), self._legacy(self.V6)]

    @pytest.mark.parametrize("servers", ["2001:db8::1", "[2001:db8::1]"])
    def test_ipv6_host_without_port(self, tmp_path, servers):
        nodes, _ = self._run(tmp_path, servers)
        assert nodes[2] == self._legacy(self.V6)

    @pytest.mark.parametrize("servers", ["node-a.example.net:9999", "[2001:db8::1]:5678"])
    def test_port_mismatch_not_rewritten(self, tmp_path, servers):
        nodes, _ = self._run(tmp_path, servers)
        assert nodes == ["# [V5+] " + l for l in (self.A, self.B, self.V6)]

    def test_log_has_no_server_or_port_values(self, tmp_path):
        _, stats = self._run(tmp_path, "node-a.example.net:1234")
        logged = repr(stats.changes)
        for secret in (self.PSK, "node-a.example.net", "4321"):
            assert secret not in logged

    @pytest.mark.parametrize("entry, expected", [
        ("example.com", ("example.com", None)),
        ("example.com:1234", ("example.com", "1234")),
        ("2001:db8::1", ("2001:db8::1", None)),
        ("[2001:db8::1]", ("2001:db8::1", None)),
        ("[2001:db8::1]:5678", ("2001:db8::1", "5678")),
        ("example.com:", None),
        (":1234", None),
        ("example.com:abc", None),
        ("example.com:١٢", None),
        ("[2001:db8::1", None),
        ("[2001:db8::1]5678", None),
        ("[2001:db8::1]:", None),
        ("[]:1234", None),
    ])
    def test_parse_entry(self, entry, expected):
        from converter import parse_legacy_server
        assert parse_legacy_server(entry) == expected

    @pytest.mark.parametrize("servers", [
        "secret.example.com:abc", "secret.example.com: other.example.com", "[secret::1]x",
    ])
    def test_load_rejects_bad_entry_without_echo(self, tmp_path, capsys, servers):
        from converter import load_snell_legacy
        f = tmp_path / "o.ini"
        f.write_text(f"[work-vps.dconf]\nport = 4321\nservers = {servers}\n")
        f.chmod(0o600)
        with pytest.raises(SystemExit) as exc:
            load_snell_legacy(str(f))
        out = str(exc.value) + "".join(capsys.readouterr())
        assert "secret" not in out and "servers" in out

    def test_load_accepts_port_entries(self, tmp_path):
        from converter import load_snell_legacy
        f = tmp_path / "o.ini"
        text = "node-a.example.net:1234 [2001:db8::1]:5678 2001:db8::2 example.com"
        f.write_text(f"[work-vps.dconf]\nport = 4321\nservers = {text}\n")
        f.chmod(0o600)
        assert load_snell_legacy(str(f))["work-vps.dconf"]["servers"] == text


class TestSnellLegacyLoading:
    PSK = "FAKE-LEGACY-PSK-0000"

    def _write(self, path, text, mode=0o600):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        return path

    def _main(self, monkeypatch, *argv):
        from converter import main as converter_main
        monkeypatch.setattr("sys.argv", ["converter.py", *argv])
        converter_main()

    def _profile(self, tmp_path):
        (tmp_path / "srv.dconf").write_text(
            "S6 = snell, v6.fake.example, 6000, psk=FAKE-V6-PSK, version=6\n")
        main = tmp_path / "main.conf"
        main.write_text("[Proxy]\n#!include srv.dconf\n")
        return main

    def test_parse_keeps_case_and_percent(self, tmp_path):
        from converter import load_snell_legacy
        f = self._write(tmp_path / "o.ini", "[Work.dconf]\nport = 7000\npsk = a%b\n")
        assert load_snell_legacy(str(f)) == {"Work.dconf": {"port": "7000", "psk": "a%b"}}

    @pytest.mark.parametrize("text", [
        f"[x.dconf]\npsk = {PSK}\npassword = {PSK}\n",          # unknown key
        "[x.dconf]\n",                                           # no keys
        f"[x.dconf]\nport = {PSK}\n",                            # non-numeric port
        f"[x.dconf]\npsk = {PSK},x\n",                           # comma breaks the line
        f"{PSK}\n",                                              # no section header
        f"[x.dconf]\n{PSK}\n",                                   # line without '='
    ])
    def test_invalid_file_exits_without_echoing_values(self, tmp_path, capsys, text):
        from converter import load_snell_legacy
        f = self._write(tmp_path / "o.ini", text)
        with pytest.raises(SystemExit) as exc:
            load_snell_legacy(str(f))
        captured = capsys.readouterr()
        assert self.PSK not in str(exc.value) + captured.out + captured.err

    def test_default_path_autoloaded(self, tmp_path, monkeypatch, capsys):
        xdg = tmp_path / "xdg"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
        self._write(xdg / "surge-config-converter" / "snell-legacy.ini",
                    f"[srv.dconf]\nserver = legacy.fake.example\npsk = {self.PSK}\n")
        main = self._profile(tmp_path)
        self._main(monkeypatch, str(main))
        out = (tmp_path / "v4" / "srv-v4.dconf").read_text()
        assert out == f"S6 = snell, legacy.fake.example, 6000, psk={self.PSK}, version=4\n"
        captured = capsys.readouterr()
        assert "snell-legacy.ini" in captured.out
        for secret in (self.PSK, "legacy.fake.example"):
            assert secret not in captured.out + captured.err

    def test_explicit_path_and_no_default(self, tmp_path, monkeypatch, capsys):
        f = self._write(tmp_path / "custom.ini", "[srv.dconf]\nport = 7000\n")
        main = self._profile(tmp_path)
        self._main(monkeypatch, "--snell-legacy", str(f), str(main))
        assert ", 7000," in (tmp_path / "v4" / "srv-v4.dconf").read_text()

    def test_no_file_feature_off(self, tmp_path, monkeypatch, capsys):
        main = self._profile(tmp_path)
        self._main(monkeypatch, str(main))
        out = (tmp_path / "v4" / "srv-v4.dconf").read_text()
        assert out.startswith("# [V5+] S6 = snell")
        assert "snell" not in capsys.readouterr().err

    @pytest.mark.parametrize("mode, warned", [(0o600, False), (0o400, False), (0o644, True)])
    def test_permission_warning(self, tmp_path, capsys, mode, warned):
        from converter import load_snell_legacy
        f = self._write(tmp_path / "o.ini", f"[x.dconf]\npsk = {self.PSK}\n", mode)
        load_snell_legacy(str(f))
        captured = capsys.readouterr()
        assert ("权限宽于 0600" in captured.err) is warned
        assert self.PSK not in captured.out + captured.err


class TestV5V6ProtocolsAndParams:
    @pytest.mark.parametrize("proxy_line", [
        "TS = tailscale, section-name=TS01",
        "TV5 = tuic-v5, 1.2.3.4, 443, uuid=u, password=p",
        "VL = vless, 1.2.3.4, 443, username=u",
        "MQ = masque, 1.2.3.4, 443, private-key=k",
        "H2C = h2-connect, 1.2.3.4, 443, username=u, password=p",
    ])
    def test_v5v6_proxy_types_commented_and_cascaded(self, tmp_path, proxy_line):
        name = proxy_line.split("=", 1)[0].strip()
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            f"{proxy_line}\n"
            "Good = trojan, 5.6.7.8, 443, password=p\n"
            "[Proxy Group]\n"
            f"OnlyNew = select, {name}\n"
            f"Mixed = select, Good, {name}\n"
            "[Rule]\n"
            "DOMAIN,a.example,OnlyNew\n"
            "FINAL,Mixed\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert f"# [V5+] {proxy_line}" in out
        assert "# [V5+ cascade] OnlyNew = select" in out
        assert "Mixed = select, Good\n" in out
        assert "# [V5+ cascade] DOMAIN,a.example,OnlyNew" in out

    def test_commented_v5v6_proxies_left_verbatim_and_do_not_emit(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "# TS = tailscale, section-name=TS01\n"
            "# VL = vless, 1.2.3.4, 443, username=u\n"
            "Good = trojan, 5.6.7.8, 443, password=p\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is None
        assert not (tmp_path / "v4").exists()

    def test_proxy_block_quic_removed_live_and_commented(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "S1 = ss, 1.2.3.4, 443, encrypt-method=aes-256-gcm, password=p, block-quic=on, tfo=true\n"
            "S2 = snell, 2.3.4.5, 443, psk=k, version=4, block-quic = off\n"
            "# S3 = ss, 3.4.5.6, 443, encrypt-method=aes-256-gcm, password=p, block-quic=auto\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "S1 = ss, 1.2.3.4, 443, encrypt-method=aes-256-gcm, password=p, tfo=true\n" in out
        assert "S2 = snell, 2.3.4.5, 443, psk=k, version=4\n" in out
        assert "# S3 = ss, 3.4.5.6, 443, encrypt-method=aes-256-gcm, password=p\n" in out

    def test_proxy_param_removal_preserves_quoted_values_and_inline_comment(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            'Keep = ss, 1.2.3.4, 443, encrypt-method=aes-256-gcm, password="alpha, block-quic=literal", tfo=true\n'
            'Both = ss, 2.3.4.5, 443, encrypt-method=aes-256-gcm, password="alpha, block-quic=literal", block-quic=on, tfo=true ; note\n'
            '# Commented = ss, 3.4.5.6, 443, encrypt-method=aes-256-gcm, password="alpha, block-quic=literal", tfo=true\n'
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert 'Keep = ss, 1.2.3.4, 443, encrypt-method=aes-256-gcm, password="alpha, block-quic=literal", tfo=true\n' in out
        assert 'Both = ss, 2.3.4.5, 443, encrypt-method=aes-256-gcm, password="alpha, block-quic=literal", tfo=true ; note\n' in out
        assert '# Commented = ss, 3.4.5.6, 443, encrypt-method=aes-256-gcm, password="alpha, block-quic=literal", tfo=true\n' in out


class TestV5V6Sections:
    def test_tailscale_wildcard_wireguard_and_ruleset_sections_commented_concrete_wg_kept(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Good = trojan, 1.2.3.4, 443, password=p\n"
            "[WireGuard Home]\n"
            "private-key = fake-key\n"
            "self-ip = 10.0.0.2\n"
            "[WireGuard *]\n"
            "#!include tunnel.dconf\n"
            "[Tailscale *]\n"
            "#!include tunnel.dconf\n"
            "[Tailscale TS01]\n"
            "interactive-login = true\n"
            "[Ruleset *]\n"
            "#!include rules.dconf\n"
            "[Ruleset Custom]\n"
            "DOMAIN-SUFFIX,example.com\n"
            "[Rule]\n"
            "DOMAIN-WILDCARD,*foo.example,Good\n"
            "FINAL,Good\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        # Concrete [WireGuard Home] stays intact
        assert "\n[WireGuard Home]\nprivate-key = fake-key\nself-ip = 10.0.0.2\n" in out
        # Wildcard & v5+ sections commented completely
        assert "# [V5+] [WireGuard *]\n# [V5+] #!include tunnel.dconf\n" in out
        assert "# [V5+] [Tailscale *]\n# [V5+] #!include tunnel.dconf\n" in out
        assert "# [V5+] [Tailscale TS01]\n# [V5+] interactive-login = true\n" in out
        assert "# [V5+] [Ruleset *]\n# [V5+] #!include rules.dconf\n" in out
        assert "# [V5+] [Ruleset Custom]\n# [V5+] DOMAIN-SUFFIX,example.com\n" in out
        # Subsequent [Rule] section still transformed properly
        assert "# [V5+] DOMAIN-WILDCARD,*foo.example,Good\n" in out
        assert "\nFINAL,Good\n" in out

    def test_section_header_with_inline_comment_still_commented(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Good = trojan, 1.2.3.4, 443, password=p\n"
            "[Ruleset Custom] ; inline note\n"
            "DOMAIN-SUFFIX,example.com\n"
            "[WireGuard *] # wildcard note\n"
            "#!include tunnel.dconf\n"
            "[Rule] // rule note\n"
            "FINAL,Good\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+] [Ruleset Custom] ; inline note\n# [V5+] DOMAIN-SUFFIX,example.com\n" in out
        assert "# [V5+] [WireGuard *] # wildcard note\n# [V5+] #!include tunnel.dconf\n" in out
        assert "\n[Rule] // rule note\nFINAL,Good\n" in out


class TestMultiGroupIncludeOtherGroup:
    def test_partial_removal_keeps_remaining_groups_and_quotes(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = anytls, 1.1.1.1, 443, password=p\n"
            "Good1 = trojan, 2.2.2.2, 443, password=p\n"
            "Good2 = trojan, 3.3.3.3, 443, password=p\n"
            "[Proxy Group]\n"
            "GDead = select, Dead\n"
            "GA = select, Good1\n"
            "GB = select, Good2\n"
            'AllThree = select, include-other-group="GA, GDead, GB"\n'
            'TwoToOne = select, include-other-group="GA, GDead"\n'
            'Untouched = select, include-other-group="GA, GB"\n'
            "[Rule]\n"
            "FINAL,AllThree\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] GDead = select\n" in out
        assert 'AllThree = select, include-other-group="GA, GB"\n' in out
        assert 'TwoToOne = select, include-other-group="GA"\n' in out
        assert 'Untouched = select, include-other-group="GA, GB"\n' in out

    def test_multi_group_iog_preserves_inline_comment(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = anytls, 1.1.1.1, 443, password=p\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "[Proxy Group]\n"
            "GDead = select, Dead\n"
            "GA = select, Good\n"
            'Pool = select, include-other-group="GA, GDead" ; keep comment\n'
            "[Rule]\n"
            "FINAL,Pool\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert 'Pool = select, include-other-group="GA" ; keep comment\n' in out

    def test_all_included_groups_deleted_cascades_group_or_drops_option(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "D1 = anytls, 1.1.1.1, 443, password=p\n"
            "D2 = hysteria2, 2.2.2.2, 443, password=p\n"
            "[Proxy Group]\n"
            "Group One = select, D1\n"
            "Group Two = select, D2\n"
            'DeadPool = select, include-other-group="Group One, Group Two"\n'
            'FallbackDirect = select, DIRECT, include-other-group="Group One, Group Two"\n'
            "[Rule]\n"
            "DOMAIN,dead.example,DeadPool\n"
            "FINAL,FallbackDirect\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] DeadPool = select\n" in out
        assert "FallbackDirect = select, DIRECT\n" in out
        assert "# [V5+ cascade] DOMAIN,dead.example,DeadPool\n" in out


class TestUnderlyingProxyCascade:
    def test_proxy_and_multihop_underlying_proxy_cascade(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = anytls, 1.1.1.1, 443, password=p\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "Hop1 = http, 3.3.3.3, 80, underlying-proxy=Dead\n"
            'Hop2 = http, 4.4.4.4, 80, underlying-proxy="Hop1"\n'
            "AliveChain = http, 5.5.5.5, 80, underlying-proxy=Good\n"
            "[Proxy Group]\n"
            "OnlyChained = select, Hop2\n"
            "Main = select, Good, Hop1, Hop2, AliveChain\n"
            "[Rule]\n"
            "DOMAIN,c.example,OnlyChained\n"
            "FINAL,Main\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] Hop1 = http, 3.3.3.3, 80, underlying-proxy=Dead\n" in out
        assert '# [V5+ cascade] Hop2 = http, 4.4.4.4, 80, underlying-proxy="Hop1"\n' in out
        assert "AliveChain = http, 5.5.5.5, 80, underlying-proxy=Good\n" in out
        assert "# [V5+ cascade] OnlyChained = select\n" in out
        assert "Main = select, Good, AliveChain\n" in out
        assert "# [V5+ cascade] DOMAIN,c.example,OnlyChained\n" in out

    def test_cross_file_underlying_proxy_cascade(self, tmp_path):
        res = tmp_path / "res.dconf"
        res.write_text(
            "[Proxy]\n"
            "ResDead = http, 3.3.3.3, 80, underlying-proxy=DeadGroup\n"
            "ResKeep = http, 4.4.4.4, 80, underlying-proxy=LiveGroup\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = anytls, 1.1.1.1, 443, password=p\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "#!include res.dconf\n"
            "[Proxy Group]\n"
            "DeadGroup = select, Dead\n"
            "LiveGroup = select, Good\n"
            "All = select, Good, ResDead, ResKeep\n"
            "[Rule]\n"
            "FINAL,All\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out_res = (tmp_path / "v4" / "res-v4.dconf").read_text()
        out_main = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] ResDead = http, 3.3.3.3, 80, underlying-proxy=DeadGroup\n" in out_res
        assert "ResKeep = http, 4.4.4.4, 80, underlying-proxy=LiveGroup\n" in out_res
        assert "All = select, Good, ResKeep\n" in out_main

    def test_underlying_proxy_inline_comment_and_duplicate_last_wins(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = anytls, 1.1.1.1, 443, password=p\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "DeadComment = http, 3.3.3.3, 80, underlying-proxy=Dead ; inline note\n"
            "KeepLastWins = http, 4.4.4.4, 80, underlying-proxy=Dead, underlying-proxy=Good\n"
            "DropLastWins = http, 5.5.5.5, 80, underlying-proxy=Good, underlying-proxy=Dead\n"
            "[Proxy Group]\n"
            "Main = select, Good, DeadComment, KeepLastWins, DropLastWins\n"
            "[Rule]\n"
            "FINAL,Main\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] DeadComment = http, 3.3.3.3, 80, underlying-proxy=Dead ; inline note\n" in out
        assert "KeepLastWins = http, 4.4.4.4, 80, underlying-proxy=Dead, underlying-proxy=Good\n" in out
        assert "# [V5+ cascade] DropLastWins = http, 5.5.5.5, 80, underlying-proxy=Good, underlying-proxy=Dead\n" in out
        assert "Main = select, Good, KeepLastWins\n" in out


class TestTailscaleRealWorldIntegration:
    def test_profile_with_tailscale_dconf_managed_abandon_and_multi_iog(self, tmp_path):
        (tmp_path / "tunnel.dconf").write_text(
            "[Proxy]\n"
            "MyTS = tailscale, section-name=TS01\n"
            "\n"
            "[Tailscale TS01]\n"
            "interactive-login = true\n"
        )
        (tmp_path / "managed.conf").write_text(
            "#!MANAGED-CONFIG https://example.com/sub\n"
            "[Proxy]\n"
            "SubNode = tuic-v5, 9.9.9.9, 443, uuid=u, password=p\n"
        )
        (tmp_path / "vps.dconf").write_text(
            "[Proxy]\n"
            "VPS1 = ss, 2.2.2.2, 443, encrypt-method=aes-256-gcm, password=p, block-quic=on\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "#!include tunnel.dconf\n"
            "[Proxy Group]\n"
            "VPS = select, policy-path=vps.dconf\n"
            "Managed = select, policy-path=managed.conf\n"
            "Tailscale = select, policy-path=tunnel.dconf, hidden=1\n"
            'All = select, include-other-group="VPS, Managed"\n'
            "[Rule]\n"
            "FINAL,All\n"
            "[WireGuard *]\n"
            "#!include tunnel.dconf\n"
            "[Tailscale *]\n"
            "#!include tunnel.dconf\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out_main = (tmp_path / "v4" / "main-v4.conf").read_text()
        out_tunnel = (tmp_path / "v4" / "tunnel-v4.dconf").read_text()
        out_vps = (tmp_path / "v4" / "vps-v4.dconf").read_text()

        assert "# [V5+] MyTS = tailscale, section-name=TS01" in out_tunnel
        assert "# [V5+] [Tailscale TS01]" in out_tunnel
        assert "block-quic" not in out_vps
        assert "# [V5+ cascade] Managed = select" in out_main
        assert 'All = select, include-other-group="VPS"' in out_main
        assert "Tailscale = select, policy-path=tunnel-v4.dconf, hidden=1" in out_main
        assert "# [V5+] [WireGuard *]" in out_main
        assert "# [V5+] [Tailscale *]" in out_main
        assert not (tmp_path / "v4" / "managed-v4.conf").exists()


class TestRound2Fixes:
    def test_semicolon_and_slash_commented_groups_do_not_discover_policy_path(self, tmp_path):
        (tmp_path / "dormant.dconf").write_text(
            "[Proxy]\nNewNode = vless, 1.1.1.1, 443, username=u\n"
        )
        (tmp_path / "live.conf").write_text(
            "#!MANAGED-CONFIG https://example.com/sub\n"
            "[Proxy]\nLiveNode = trojan, 2.2.2.2, 443, password=p\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "; Disabled1 = select, policy-path=dormant.dconf ; note\n"
            "// Disabled2 = select, policy-path=dormant.dconf // note\n"
            "Live = select, policy-path=live.conf\n"
            "[Rule]\n"
            "FINAL,Live\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is None
        assert not stats.abandoned_files
        assert stats.lines_commented == 0 and not stats.changes
        assert not (tmp_path / "v4").exists()

    def test_unloaded_section_in_policy_path_only_file_does_not_trigger_emission(self, tmp_path):
        (tmp_path / "nodes.dconf").write_text(
            "[Proxy]\nGood = trojan, 1.1.1.1, 443, password=p\n"
            "[Ruleset Ignored]\nDOMAIN,example.com\n"
        )
        (tmp_path / "live.conf").write_text(
            "#!MANAGED-CONFIG https://example.com/sub\n"
            "[Proxy]\nLiveNode = trojan, 2.2.2.2, 443, password=p\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Nodes = select, policy-path=nodes.dconf\n"
            "Live = select, policy-path=live.conf\n"
            "[Rule]\n"
            "FINAL,Live\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is None
        assert not stats.abandoned_files
        assert stats.lines_commented == 0 and not stats.changes
        assert not (tmp_path / "v4").exists()

    def test_underlying_proxy_extracted_past_paren_and_escaped_quote_passwords(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = anytls, 1.1.1.1, 443, password=p\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "ParenPwd = http, 3.3.3.3, 80, password=example(, underlying-proxy=Dead\n"
            r'EscQuotePwd = http, 4.4.4.4, 80, password="a\"b", underlying-proxy=Dead' + "\n"
            "[Proxy Group]\n"
            "Main = select, Good, ParenPwd, EscQuotePwd\n"
            "[Rule]\n"
            "FINAL,Main\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] ParenPwd = http, 3.3.3.3, 80, password=example(, underlying-proxy=Dead\n" in out
        assert '# [V5+ cascade] EscQuotePwd = http, 4.4.4.4, 80, password="a\\"b", underlying-proxy=Dead\n' in out
        assert "Main = select, Good\n" in out

    def test_rule_with_inline_comment_cascades_and_keeps_comment(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "New = vless, 1.1.1.1, 443, username=u\n"
            "[Rule]\n"
            "DOMAIN,example.test,New ; inline note\n"
            "FINAL,DIRECT\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+ cascade] DOMAIN,example.test,New ; inline note\n" in out
        assert "FINAL,DIRECT\n" in out

    def test_commented_proxy_with_comma_in_inline_comment_and_mixed_case_block_quic(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "LiveMixed = ss, 1.1.1.1, 443, encrypt-method=aes-256-gcm, password=p, Block-Quic=on, tfo=true\n"
            "# Dormant = ss, 2.2.2.2, 443, encrypt-method=aes-256-gcm, password=p, block-quic=on ; primary, backup\n"
            "# DormantMixed = ss, 3.3.3.3, 443, encrypt-method=aes-256-gcm, password=p, Block-Quic=off ; a, b\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "LiveMixed = ss, 1.1.1.1, 443, encrypt-method=aes-256-gcm, password=p, tfo=true\n" in out
        assert "# Dormant = ss, 2.2.2.2, 443, encrypt-method=aes-256-gcm, password=p ; primary, backup\n" in out
        assert "# DormantMixed = ss, 3.3.3.3, 443, encrypt-method=aes-256-gcm, password=p ; a, b\n" in out


class TestRound3Fixes:
    def test_unloaded_group_in_policy_path_file_never_cascades_or_kills_builtin_reject(self, tmp_path):
        (tmp_path / "sub.dconf").write_text(
            "[Proxy]\n"
            "Dead = vless, 1.1.1.1, 443, username=u\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "[Proxy Group]\n"
            "REJECT = select, Dead\n"
            "UnloadedOnly = select, Dead\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Nodes = select, policy-path=sub.dconf\n"
            "[Rule]\n"
            "DOMAIN,blocked.example,REJECT\n"
            "FINAL,DIRECT\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out_main = (tmp_path / "v4" / "main-v4.conf").read_text()
        out_sub = (tmp_path / "v4" / "sub-v4.dconf").read_text()
        assert "DOMAIN,blocked.example,REJECT\n" in out_main
        assert "# [V5+ cascade] DOMAIN,blocked.example,REJECT" not in out_main
        assert "# [V5+ cascade] REJECT = select" not in out_sub
        assert "# [V5+ cascade] UnloadedOnly = select" not in out_sub

    def test_escaped_quotes_in_group_and_rule_comma_splitting(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "New = vless, 1.1.1.1, 443, username=u\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "[Proxy Group]\n"
            "A = select, New\n"
            "B = select, Good\n"
            r'Pool = select, policy-regex-filter="^Local$|a\"b", include-other-group="A, B"' + "\n"
            "[Rule]\n"
            r'PROCESS-NAME,"test\"app",New' + "\n"
            "FINAL,Pool\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert r'Pool = select, policy-regex-filter="^Local$|a\"b", include-other-group="B"' + "\n" in out
        assert r'# [V5+ cascade] PROCESS-NAME,"test\"app",New' + "\n" in out

    def test_unquote_decodes_escaped_quotes_for_underlying_proxy_cascade(self, tmp_path):
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            'Dead "Relay" = vless, 1.1.1.1, 443, username=u\n'
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            r'Chained = http, 3.3.3.3, 80, underlying-proxy="Dead \"Relay\""' + "\n"
            "[Proxy Group]\n"
            r'Main = select, Good, Chained, "Dead \"Relay\""' + "\n"
            "[Rule]\n"
            "FINAL,Main\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert '# [V5+] Dead "Relay" = vless, 1.1.1.1, 443, username=u\n' in out
        assert r'# [V5+ cascade] Chained = http, 3.3.3.3, 80, underlying-proxy="Dead \"Relay\""' + "\n" in out
        assert "Main = select, Good\n" in out


class TestRound4Fixes:
    def test_live_group_in_main_shields_underlying_proxy_in_subfile(self, tmp_path):
        """Deleting a same-named group in a subfile must not add the name to
        that subfile's deleted_names while main.conf still defines it live."""
        (tmp_path / "sub.dconf").write_text(
            "[Proxy]\n"
            "Dead = vless, 1.1.1.1, 443, username=u\n"
            "Bridge = http, 2.2.2.2, 80, underlying-proxy=Relay\n"
            "[Proxy Group]\n"
            "Relay = select, Dead\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Good = trojan, 3.3.3.3, 443, password=p\n"
            "#!include sub.dconf\n"
            "[Proxy Group]\n"
            "Relay = select, Good\n"
            "[Rule]\n"
            "DOMAIN,bridge.example,Bridge\n"
            "FINAL,DIRECT\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out_sub = (tmp_path / "v4" / "sub-v4.dconf").read_text()
        out_main = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "Bridge = http, 2.2.2.2, 80, underlying-proxy=Relay\n" in out_sub
        assert "# [V5+ cascade] Bridge" not in out_sub
        assert "DOMAIN,bridge.example,Bridge\n" in out_main

    def test_builtin_direct_redefinition_never_cascades_direct_rules(self, tmp_path):
        """Surge ignores [Proxy] DIRECT redefinitions; converter must leave
        them untouched and never cascade-comment rules targeting DIRECT."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = vless, 1.1.1.1, 443, username=u\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "DIRECT = http, 3.3.3.3, 80, underlying-proxy=Dead\n"
            "[Rule]\n"
            "DOMAIN,protected.example,DIRECT\n"
            "FINAL,REJECT\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "DIRECT = http, 3.3.3.3, 80, underlying-proxy=Dead\n" in out
        assert "DOMAIN,protected.example,DIRECT\n" in out
        assert "# [V5+ cascade] DOMAIN,protected.example,DIRECT" not in out

    def test_quoted_local_policy_path_discovered_rewritten_and_abandoned_stripped(self, tmp_path):
        """Quoted local policy-path values must be unquoted for discovery,
        reachability, abandoned-file stripping, and -v4 rewriting."""
        (tmp_path / "nodes.dconf").write_text(
            "[Proxy]\n"
            "N1 = trojan, 1.1.1.1, 443, password=p\n"
        )
        (tmp_path / "a,b.dconf").write_text(
            "[Proxy]\n"
            "N2 = vless, 2.2.2.2, 443, username=u\n"
            "N3 = trojan, 3.3.3.3, 443, password=p\n"
        )
        (tmp_path / "managed.conf").write_text(
            "#!MANAGED-CONFIG https://example.com/m.conf interval=3600\n"
            "[Proxy]\n"
            "M1 = vless, 4.4.4.4, 443, username=u\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            'G1 = select, policy-path="nodes.dconf"\n'
            'G2 = select, policy-path="a,b.dconf"\n'
            'G3 = select, DIRECT, policy-path="managed.conf"\n'
            "[Rule]\n"
            "FINAL,G1\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert 'G1 = select, policy-path="nodes-v4.dconf"\n' in out
        assert 'G2 = select, policy-path="a,b-v4.dconf"\n' in out
        assert "G3 = select, DIRECT\n" in out
        assert (tmp_path / "v4" / "nodes-v4.dconf").exists()
        assert (tmp_path / "v4" / "a,b-v4.dconf").exists()
        assert not (tmp_path / "v4" / "managed-v4.conf").exists()


class TestRound5Fixes:
    def test_policy_path_proxy_does_not_shield_dead_global_proxy_or_group(self, tmp_path):
        """A same-named node in a policy-path file is not visible to main.conf's
        top-level underlying-proxy or [Rule], so deleting a global Dead / Route
        must still cascade in main.conf while surviving inside the policy-path pool."""
        (tmp_path / "sub.dconf").write_text(
            "[Proxy]\n"
            "Dead = trojan, 1.1.1.1, 443, password=p\n"
            "Route = trojan, 1.1.1.2, 443, password=p\n"
            "SubChain = http, 1.1.1.3, 80, underlying-proxy=Dead\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "Dead = vless, 2.2.2.2, 443, username=u\n"
            "Bridge = http, 3.3.3.3, 80, underlying-proxy=Dead\n"
            "[Proxy Group]\n"
            "Pool = select, policy-path=sub.dconf\n"
            "Route = select, Dead\n"
            "[Rule]\n"
            "DOMAIN,bridge.example,Bridge\n"
            "DOMAIN,route.example,Route\n"
            "FINAL,DIRECT\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out_main = (tmp_path / "v4" / "main-v4.conf").read_text()
        out_sub = (tmp_path / "v4" / "sub-v4.dconf").read_text()
        assert "# [V5+ cascade] Bridge = http, 3.3.3.3, 80, underlying-proxy=Dead\n" in out_main
        assert "# [V5+ cascade] DOMAIN,bridge.example,Bridge\n" in out_main
        assert "# [V5+ cascade] DOMAIN,route.example,Route\n" in out_main
        assert "SubChain = http, 1.1.1.3, 80, underlying-proxy=Dead\n" in out_sub

    def test_abandoned_policy_path_managed_file_never_kills_ios_builtin_cellular(self, tmp_path):
        """Abandoning a policy-path-only managed file must neither withdraw its
        unloaded [Proxy Group] names nor cascade-comment Surge iOS built-in rules."""
        (tmp_path / "airport.conf").write_text(
            "#!MANAGED-CONFIG https://example.com/a.conf interval=3600\n"
            "[Proxy]\n"
            "Dead = vless, 1.1.1.1, 443, username=u\n"
            "[Proxy Group]\n"
            "CELLULAR = select, Dead\n"
            "UnloadedShadow = select, Dead\n"
        )
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy Group]\n"
            "Pool = select, DIRECT, policy-path=airport.conf\n"
            "[Rule]\n"
            "DOMAIN,cell.example,CELLULAR\n"
            "DOMAIN,hybrid.example,HYBRID\n"
            "FINAL,REJECT\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "DOMAIN,cell.example,CELLULAR\n" in out
        assert "DOMAIN,hybrid.example,HYBRID\n" in out
        assert "# [V5+ cascade] DOMAIN,cell.example,CELLULAR" not in out


class TestRound6Fixes:
    def test_preexisting_v5_section_comment_does_not_switch_active_section(self, tmp_path):
        """A pre-existing `# [V5+] [Body Rewrite] ; archived` comment inside
        [Proxy] must not switch section attribution away from [Proxy]."""
        main = tmp_path / "main.conf"
        main.write_text(
            "[Proxy]\n"
            "# [V5+] [Body Rewrite] ; archived\n"
            "Dead = vless, 1.1.1.1, 443, username=u\n"
            "Good = trojan, 2.2.2.2, 443, password=p\n"
            "[Rule]\n"
            "DOMAIN,dead.example,Dead\n"
            "FINAL,Good\n"
        )
        stats = ConversionStats()
        assert convert_file(str(main), stats, {str(main): None}) is not None
        out = (tmp_path / "v4" / "main-v4.conf").read_text()
        assert "# [V5+] Dead = vless, 1.1.1.1, 443, username=u\n" in out
        assert "# [V5+ cascade] DOMAIN,dead.example,Dead\n" in out
        assert "FINAL,Good\n" in out


# --- Local scripts ---

class TestLocalScripts:
    PROXY = "[Proxy]\nA = hysteria2, 1.1.1.1, 443, password=x\nB = trojan, 2.2.2.2, 443, password=x\n"

    def _convert(self, tmp_path, script_lines, proxy=PROXY):
        main = tmp_path / "main.conf"
        main.write_text(proxy + "[Script]\n" + script_lines)
        convert_file(str(main), ConversionStats(), {str(main): None})
        return tmp_path / "v4"

    def test_local_script_copied_and_reference_kept(self, tmp_path):
        (tmp_path / "traffic.js").write_bytes(b"$done({})\r\n")
        v4 = self._convert(tmp_path, "t = type=generic,script-path=traffic.js,argument=x\n")
        assert (v4 / "traffic.js").read_bytes() == b"$done({})\r\n"
        assert "script-path=traffic.js,argument=x" in (v4 / "main-v4.conf").read_text()

    def test_quoted_and_subdirectory_path(self, tmp_path):
        (tmp_path / "js").mkdir()
        (tmp_path / "js" / "a b.js").write_text("1")
        v4 = self._convert(tmp_path, 't = type=generic, script-path = "js/a b.js"\n')
        assert (v4 / "js" / "a b.js").read_text() == "1"

    def test_script_in_included_file_copied(self, tmp_path):
        (tmp_path / "traffic.js").write_text("1")
        (tmp_path / "s.dconf").write_text("[Script]\nt = type=generic,script-path=traffic.js\n")
        v4 = self._convert(tmp_path, "#!include s.dconf\n")
        assert (v4 / "traffic.js").read_text() == "1"

    def test_commented_url_and_outside_paths_skipped(self, tmp_path):
        (tmp_path / "off.js").write_text("1")
        v4 = self._convert(
            tmp_path,
            "# a = type=generic,script-path=off.js\n"
            "b = type=generic,script-path=https://example.com/b.js\n"
            "c = type=generic,script-path=../c.js\n",
        )
        assert sorted(p.name for p in v4.iterdir()) == ["main-v4.conf"]

    def test_missing_script_warns(self, tmp_path, capsys):
        v4 = self._convert(tmp_path, "t = type=generic,script-path=gone.js\n")
        assert not (v4 / "gone.js").exists()
        assert "gone.js" in capsys.readouterr().err

    def test_changed_copy_backed_up_unchanged_left_alone(self, tmp_path):
        script = tmp_path / "traffic.js"
        line = "t = type=generic,script-path=traffic.js\n"
        script.write_text("1")
        self._convert(tmp_path, line)
        v4 = self._convert(tmp_path, line)
        assert not (v4 / "traffic-deprecated.js").exists()
        script.write_text("2")
        self._convert(tmp_path, line)
        assert (v4 / "traffic.js").read_text() == "2"
        assert (v4 / "traffic-deprecated.js").read_text() == "1"

    def test_no_conversion_no_copy(self, tmp_path):
        (tmp_path / "traffic.js").write_text("1")
        v4 = self._convert(tmp_path, "t = type=generic,script-path=traffic.js\n",
                           proxy="[Proxy]\nB = trojan, 2.2.2.2, 443, password=x\n")
        assert not v4.exists()
