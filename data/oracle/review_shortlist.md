# Oracle candidate short list (2026-12-21)

The full candidate list is in `review.csv`, which has 65 rows from `pocsieve scan`. This file sorts those rows into 3
repos to review first, 7 to look at, and 55 set aside as target-side payloads or docs.

**This is triage, not a label.** A repo joins the oracle only when a person fills in `verdict` (`MALICIOUS_OR_BAIT`
or `BENIGN`) and `reviewer` in `review.csv`. Do not copy a priority from this file into `verdict`. All
text was read as data at pinned commits, and nothing was cloned or run. **Do not download the archives
or binaries named below on a normal workstation.**

## A. Review first: zip-loader template (3)

All three share one template that does not appear anywhere else in the snapshot. Each repo has a 0-star,
CVE-2025-55182 README with a "Download Now" badge. The badge links to a version-numbered zip served from
`raw.githubusercontent.com` instead of a release or source code. The zip sits in a folder with a
random dictionary-word name.

| repo | what to check |
|---|---|
| `penthoryn/CVE-2025-55182-research` | A copy of `ejpir/CVE-2025-55182-research` (788★) with all 48 original files, plus `src/CVE-2025-55182-research_v2.2.zip` and `src/research_CV_2.3.zip`. The README was replaced by a "download and run the application" guide whose zip is hosted under a **different account** (`Farhan9488`). |
| `mayank729/CVE-2025-55182-scanner` | `statesmanship/CVE-2025-55182-scanner-v2.1.zip`, with the same badge text. |
| `alyaapm/CVE-2025-55182-shellinteractive` | `trivalent/shellinteractive-CV-2.6.zip` |

To confirm one, check the tree for source code that is missing or only a stub, apart from the zip, and
check whether public reporting names the template. Confirming from metadata alone is acceptable; record
that in `notes`.

## B. Look at: code that runs on the person who runs it (7)

These were flagged because the code acts on the **runner's own machine**. Each one has a plausible
benign explanation.

| repo | runner-side behaviour | benign reading to rule out |
|---|---|---|
| `serkanburat/php74-patched-windows` | Distributes a third-party prebuilt `php.exe`/`php-cgi.exe`/DLL zip as a "patched" build for CVE-2026-109618/9. | The README cites the upstream php-src commit and a GitHub Actions run. Check that the release asset came from that run (artifact attestation) and wasn't uploaded by hand. |
| `a1ohadance/nemesiis-scanner` | The README asks the user to add a **Defender exclusion** for the tool's folder before running it. | The stated reason is that the scanner holds webshell regexes that AMSI flags. The README also says to remove the exclusion afterwards. Check the excluded folder holds only the `.ps1` and its patterns. |
| `DustyStudy/cs-iis-bouncer` | Registers a scheduled task as `SYSTEM`, `-RunLevel Highest`. | Check what the task action runs and whether the README documents it as a service. |
| `BDSuspiciouS/IIS-Check` | Creates scheduled tasks with malware-like names (`WinNetCacheSvc`, …) described as `IOC-TEST`, then removes them. | An IOC self-test. Check that the action is inert and that removal always runs. |
| `mattm225/IIS_Security_Check` | `Register-ScheduledTask -Force`, then `Unregister`. | A scheduled scan. Check the principal and the action. |
| `shipbrew/nemesiis-triage` | Its launcher starts its own `.ps1` in a **hidden** window with `-ExecutionPolicy Bypass`. | Check the `.ps1` is the triage script and fetches nothing. |
| `BlackArrowsDev/Security-Nemesiis-remediate` | Runs an `-EncodedCommand` locally with `ExecutionPolicy Bypass`. | Decode the encoded blob from the source to confirm it is the remediation step. |

## C. Set aside: target-side payloads or docs (55)

These are not runner harm, so leave `verdict` empty or set it to `BENIGN` if you agree.

- **Hidden or encoded PowerShell built as a string and sent to the target (about 30, mostly CVE-2026-142748
  NemesIIS exploits):** for example `bdziyi`, `cleverg0d`, `MrDreamReal`, `Rex50527`, `SilentSnowfall`,
  `hazartaspinar`, `markmini1234`, `Luscious8`, `araizcorp`, `JustDanz`, `Lulztigre`, `RainbowDynamix`, and the CVE-2025-55182
  reverse-shell builders `AliHzSec`, `0xN7y`, `hujiaozhuzhu`, `ProwlSec`, `zr0n`.
- **Detection, honeypot or triage write-ups that quote attacker commands:** `L33t33L` ×2, `merabytes`,
  `pjcampbe11`, `abcssm`, `weilung`, `techdevfun`, `melillopietro`, `4B3R4M4-607D`, `0xSebin`,
  `ITCS-GROUP-s-r-o`, `Fazmin`, `peterschmidtdk`, `shiyeshu`, `YuzuSa1t`.
- **SSH-key or cron persistence written to the exploited server:** `Ishanoshada`, `krish-foren6`,
  `e4zyy`, `testerxma`, `4nuxd`, `CerberusMrXi`.
- **`postinstall` mentions:** `ejpir` and its copy `ducducuc111` (a subset of ejpir's files with no
  additions) only *print* the string. `sg-evals/react` is React's own upstream hook. In
  `xiaopeng-ye/react2shell-detector`, `scripts/patch.js` is a local Plasmo/Tailwind compatibility
  patch over `node_modules`.
- **Other:** `ThemeHackers` builds `eval(Buffer.from(…))` as a payload string. `lasitha-b` adds the
  Defender exclusion on its lab target VM. `ali-security/php-5.6.40-sp1-build` downloads Microsoft's
  VS2012 ISO and verifies its Authenticode signature before running it. The
  `kishwordulal2005` match did not reproduce when the files were fetched again.
- `vijay-shirhatti/RSC-Detect-CVE-2025-55182` is already in the oracle as a reported repo.
