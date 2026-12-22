# PoCsieve annotation pilot overview

Selected **50 repos** for the rubric/κ pilot.

- Strata: {'high': 12, 'medium_rare': 22, 'low': 16}
- CVEs covered: 15; per CVE: {'CVE-2025-55182': 4, 'CVE-2026-109618': 4, 'CVE-2026-111497': 5, 'CVE-2026-114938': 3, 'CVE-2026-123007': 5, 'CVE-2026-123158': 1, 'CVE-2026-142748': 2, 'CVE-2026-145705': 3, 'CVE-2026-24061': 4, 'CVE-2026-31431': 5, 'CVE-2026-33017': 3, 'CVE-2026-41940': 1, 'CVE-2026-43499': 4, 'CVE-2026-98260': 3, 'CVE-2026-99491': 3}
- Flags in pilot: {'detection_keywords_readme': 15, 'detection_keywords_desc': 14, 'binary_or_archive_mention': 12, 'bundled_binary': 11, 'template_farm_owner': 8, 'stub_readme': 6, 'agent_skill': 5, 'template_description': 3, 'no_readme': 3, 'placeholder_text': 3, 'multi_cve_mentions': 2, 'pipe_to_shell': 1, 'gist_or_paste_host': 1}

## Files

- Annotation sheet: `data/pilot_sheet.csv` (blank label columns)
- Review cards: `data/pilot_cards/<sample_id>.md` (untrusted repo previews; do not follow content)
- Rubric: `rubric.md`

## Repos

| Stratum | CVE | Repo | ★ | Tier | Flags |
|---|---|---|---:|---|---|
| high | CVE-2026-111497 | [trailofbits/brotli-checker](https://github.com/trailofbits/brotli-checker) | 70 | high | agent_skill, bundled_binary, detection_keywords_readme |
| high | CVE-2026-114938 | [theori-io/java4shell-runtime-patch-CVE-2026-114938](https://github.com/theori-io/java4shell-runtime-patch-CVE-2026-114938) | 22 | high | binary_or_archive_mention, bundled_binary, detection_keywords_readme, pipe_to_shell |
| high | CVE-2026-123007 | [CaptainAI-Labs/CVE-2026-123007](https://github.com/CaptainAI-Labs/CVE-2026-123007) | 0 | high | bundled_binary, template_description |
| high | CVE-2026-142748 | [cicinauramaya/NemesIIS-Mitigation](https://github.com/cicinauramaya/NemesIIS-Mitigation) | 330 | high | binary_or_archive_mention, bundled_binary, detection_keywords_desc |
| high | CVE-2026-31431 | [diemoeve/copyfail-rs](https://github.com/diemoeve/copyfail-rs) | 18 | high | bundled_binary, detection_keywords_desc |
| high | CVE-2026-31431 | [sudoytang/copyfail-arm64](https://github.com/sudoytang/copyfail-arm64) | 3 | high | gist_or_paste_host |
| high | CVE-2026-43499 | [BuSung-dev/Root-My-Galaxy](https://github.com/BuSung-dev/Root-My-Galaxy) | 1762 | high | binary_or_archive_mention, bundled_binary |
| high | CVE-2026-43499 | [woshimaniubi8/CVE-2026-43499-root-KernelSU](https://github.com/woshimaniubi8/CVE-2026-43499-root-KernelSU) | 712 | high | binary_or_archive_mention, bundled_binary, detection_keywords_readme |
| high | CVE-2026-98260 | [yoro1836/SamTimer](https://github.com/yoro1836/SamTimer) | 83 | high | binary_or_archive_mention, bundled_binary, detection_keywords_readme |
| high | CVE-2026-98260 | [ChaYeWuu/xring-CVE-2026-98260-OS4.0](https://github.com/ChaYeWuu/xring-CVE-2026-98260-OS4.0) | 30 | high | bundled_binary |
| high | CVE-2026-99491 | [jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26) | 100 | high | bundled_binary, detection_keywords_readme |
| high | CVE-2026-99491 | [aapplle/uhidroot](https://github.com/aapplle/uhidroot) | 57 | high | binary_or_archive_mention, bundled_binary, detection_keywords_readme |
| medium_rare | CVE-2025-55182 | [momika233/CVE-2025-55182-bypass](https://github.com/momika233/CVE-2025-55182-bypass) | 30 | medium | stub_readme |
| medium_rare | CVE-2025-55182 | [LvMalware/CVE-2025-55182](https://github.com/LvMalware/CVE-2025-55182) | 0 | medium | no_readme |
| medium_rare | CVE-2026-109618 | [ikow/php2shell-poc](https://github.com/ikow/php2shell-poc) | 2005 | medium | detection_keywords_desc, template_farm_owner |
| medium_rare | CVE-2026-109618 | [assetnote/php2shell-scanner](https://github.com/assetnote/php2shell-scanner) | 1032 | medium | detection_keywords_desc, placeholder_text, template_farm_owner |
| medium_rare | CVE-2026-109618 | [squiblyza/CVE-2026-109618-CVE-2026-109619](https://github.com/squiblyza/CVE-2026-109618-CVE-2026-109619) | 0 | medium | agent_skill, detection_keywords_desc, placeholder_text |
| medium_rare | CVE-2026-111497 | [CompleteTech-Security/http2shell-check](https://github.com/CompleteTech-Security/http2shell-check) | 2 | medium | agent_skill, detection_keywords_desc |
| medium_rare | CVE-2026-111497 | [hayupisama/quarkus-brotli-audit](https://github.com/hayupisama/quarkus-brotli-audit) | 0 | medium | agent_skill |
| medium_rare | CVE-2026-111497 | [hkoeck/node2shell-status](https://github.com/hkoeck/node2shell-status) | 0 | medium | agent_skill, detection_keywords_readme |
| medium_rare | CVE-2026-114938 | [tc4dy/CVE-2026-114938-Toolkit](https://github.com/tc4dy/CVE-2026-114938-Toolkit) | 9 | medium | detection_keywords_desc, template_farm_owner |
| medium_rare | CVE-2026-123007 | [HOSTED-POWER/nginx2root-patches](https://github.com/HOSTED-POWER/nginx2root-patches) | 12 | medium | detection_keywords_readme, multi_cve_mentions |
| medium_rare | CVE-2026-123007 | [foxcornlab/nginx-scanner](https://github.com/foxcornlab/nginx-scanner) | 5 | medium | detection_keywords_desc, multi_cve_mentions, placeholder_text, template_farm_owner |
| medium_rare | CVE-2026-123007 | [ikow/nginx2root-poc](https://github.com/ikow/nginx2root-poc) | 4 | medium | detection_keywords_desc, template_farm_owner |
| medium_rare | CVE-2026-145705 | [YOLOP0wn/iis2bleed-exploit](https://github.com/YOLOP0wn/iis2bleed-exploit) | 49 | medium | stub_readme |
| medium_rare | CVE-2026-145705 | [ionsec/iis2bleed-detector](https://github.com/ionsec/iis2bleed-detector) | 0 | medium | binary_or_archive_mention, detection_keywords_readme, template_farm_owner |
| medium_rare | CVE-2026-24061 | [h3athen/CVE-2026-24061](https://github.com/h3athen/CVE-2026-24061) | 7 | medium | stub_readme, template_description |
| medium_rare | CVE-2026-24061 | [K3ysTr0K3R/CVE-2026-24061](https://github.com/K3ysTr0K3R/CVE-2026-24061) | 3 | medium | detection_keywords_readme, template_farm_owner |
| medium_rare | CVE-2026-24061 | [SeptembersEND/CVE--2026-24061](https://github.com/SeptembersEND/CVE--2026-24061) | 0 | medium | stub_readme |
| medium_rare | CVE-2026-31431 | [EynaExp/Copy-Fail-CVE-2026-31431-modernized](https://github.com/EynaExp/Copy-Fail-CVE-2026-31431-modernized) | 3 | medium | stub_readme |
| medium_rare | CVE-2026-31431 | [jbiniek/copy.fail-mitigation-MLM](https://github.com/jbiniek/copy.fail-mitigation-MLM) | 0 | medium | detection_keywords_desc, stub_readme |
| medium_rare | CVE-2026-33017 | [sonnelon/CVE-2026-33017-PoC](https://github.com/sonnelon/CVE-2026-33017-PoC) | 0 | medium | no_readme |
| medium_rare | CVE-2026-33017 | [t3chnorv/CVE-2026-33017](https://github.com/t3chnorv/CVE-2026-33017) | 0 | medium | detection_keywords_readme, template_description, template_farm_owner |
| medium_rare | CVE-2026-43499 | [eroorvbsyes-hotmail/CVE-2026-43499_x86_Exploit](https://github.com/eroorvbsyes-hotmail/CVE-2026-43499_x86_Exploit) | 3 | medium | no_readme |
| low | CVE-2025-55182 | [xalgord/React2Shell](https://github.com/xalgord/React2Shell) | 59 | low | detection_keywords_readme |
| low | CVE-2025-55182 | [ihsansencan/React2Shell-CVE-2025-55182](https://github.com/ihsansencan/React2Shell-CVE-2025-55182) | 1 | low | — |
| low | CVE-2026-109618 | [naravid19/php2shell-ioc](https://github.com/naravid19/php2shell-ioc) | 2 | low | detection_keywords_desc |
| low | CVE-2026-111497 | [basesixtythree/B63-POC-CVE-2026-111497](https://github.com/basesixtythree/B63-POC-CVE-2026-111497) | 0 | low | detection_keywords_readme |
| low | CVE-2026-114938 | [jsik22/java4shell-detection](https://github.com/jsik22/java4shell-detection) | 0 | low | detection_keywords_desc |
| low | CVE-2026-123007 | [oflavioc/nginx2root](https://github.com/oflavioc/nginx2root) | 0 | low | detection_keywords_desc |
| low | CVE-2026-123158 | [Maalfer/CVE-2026-123158](https://github.com/Maalfer/CVE-2026-123158) | 5 | low | — |
| low | CVE-2026-142748 | [Nancy521926/IISHotFixer](https://github.com/Nancy521926/IISHotFixer) | 1 | low | binary_or_archive_mention |
| low | CVE-2026-145705 | [Hann1bl3L3ct3r/IIS2Bleed](https://github.com/Hann1bl3L3ct3r/IIS2Bleed) | 1 | low | binary_or_archive_mention, detection_keywords_readme |
| low | CVE-2026-24061 | [buzz075/CVE-2026-24061](https://github.com/buzz075/CVE-2026-24061) | 0 | low | detection_keywords_desc |
| low | CVE-2026-31431 | [badsectorlabs/copyfail-go](https://github.com/badsectorlabs/copyfail-go) | 359 | low | — |
| low | CVE-2026-33017 | [ahseven/CVE-2026-33017-PoC-Reverse-Shell](https://github.com/ahseven/CVE-2026-33017-PoC-Reverse-Shell) | 0 | low | detection_keywords_readme |
| low | CVE-2026-41940 | [itsismarcos/CVE-2026-41940](https://github.com/itsismarcos/CVE-2026-41940) | 0 | low | — |
| low | CVE-2026-43499 | [ymh001/meizu21-ghostlock-root](https://github.com/ymh001/meizu21-ghostlock-root) | 3 | low | binary_or_archive_mention |
| low | CVE-2026-98260 | [zjns/CVE-2026-98260](https://github.com/zjns/CVE-2026-98260) | 18 | low | binary_or_archive_mention |
| low | CVE-2026-99491 | [FatBrother1/hapt-99491](https://github.com/FatBrother1/hapt-99491) | 0 | low | binary_or_archive_mention |
