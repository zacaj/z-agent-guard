"""z-agent-guard tests. Run: python3 -m unittest discover -s tests

Each test gets an empty temp config dir (ZAG_CONFIG) so the live rules are never
read or written.
"""
import contextlib
import io
import json
import shutil
import os
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_tmpConfig = tempfile.mkdtemp(prefix="zag-test-config-")
os.environ["ZAG_CONFIG"] = _tmpConfig
sys.path.insert(0, ROOT)

from zag import grants, hook, ledger, rules, storage  # noqa: E402

ENTRY = os.path.join(ROOT, "z-agent-guard.py")


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="zag-test-")
        storage.RULES_PATH = os.path.join(self.dir, "rules.json")
        storage.RULES_DIR = os.path.join(self.dir, "rules.d")
        storage.ARCHIVE_PATH = os.path.join(self.dir, "rules.archive.json")
        storage.MAINT_STAMP = os.path.join(self.dir, ".maintenance")
        storage.RECOVERY_PATH = os.path.join(self.dir, "rules.recovery.json")
        ledger.LEDGER_PATH = os.path.join(self.dir, "ledger.json")
        storage.DESKTOP_SESSIONS_DIR = os.path.join(self.dir, "desktop")
        with open(storage.MAINT_STAMP, "w"):
            pass  # no maintenance unless a test asks for it
        rules.currentEnv = lambda: "host"

    def writeRules(self, ruleList, **extra):
        storage.writeJson(storage.RULES_PATH, {"rules": ruleList, "pending": [], **extra})

    def decide(self, cmd, cwd="/", session="S"):
        return hook.decide(cmd, cwd, session, storage.loadRules())[0]

    def run_(self, fn, data):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            fn(data)
        text = out.getvalue().strip()
        return json.loads(text) if text else None

    def pre(self, cmd, tid="t1", **kw):
        d = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd},
             "session_id": "S", "cwd": "/", "tool_use_id": tid, **kw}
        out = self.run_(hook.handlePre, d)
        return out["hookSpecificOutput"]["permissionDecision"] if out else None


class TestRm(GuardTest):
    def test_tmp_dirs(self):
        self.assertEqual(self.decide("rm -rf /tmp/x"), "allow")
        self.assertEqual(self.decide("sudo rm -rf /var/tmp/a/tmp/b"), "allow")
        self.assertEqual(self.decide("rm -rf /var/tmp/x/*"), "allow")

    def test_tmp_dir_itself_or_glob_in_it(self):
        self.assertEqual(self.decide("rm -rf /var/tmp"), "ask")
        self.assertEqual(self.decide("rm -rf /tmp/*"), "ask")

    def test_dotdot_and_trailing_slash_symlink(self):
        self.assertEqual(self.decide("rm -rf /var/tmp/a/../../etc"), "ask")
        link = os.path.join(self.dir, "tmp", "link")
        os.makedirs(os.path.dirname(link))
        os.symlink("/etc", link)
        self.assertEqual(self.decide(f"rm -rf {link}"), "allow")
        self.assertEqual(self.decide(f"rm -rf {link}/"), "ask")

    def test_outside_tmp_asks(self):
        self.assertEqual(self.decide("rm -rf /opt/x"), "ask")

    def test_deny_with_placeholders(self):
        self.writeRules([{"decision": "deny", "kind": "cmd", "sudo": True, "session": "*", "path": "/",
                          "env": "*", "match": r"re:(sudo )?rm( -\S+)* ({home}/?|{project}/?\*?)"}])
        self.assertEqual(self.decide("rm -rf ~"), "deny")
        proj = os.path.join(self.dir, "p")
        os.makedirs(os.path.join(proj, ".git"))
        self.assertEqual(self.decide("rm -rf .", cwd=proj), "deny")
        self.assertEqual(self.decide("rm -rf ./build", cwd=proj), "allow")  # project is under /tmp
        self.assertEqual(self.decide("rm -rf .", cwd="/opt/proj"), "deny")  # no repo: project = cwd
        self.assertEqual(self.decide("rm -rf ./build", cwd="/opt/proj"), "ask")


class TestSudo(GuardTest):
    def test_read_only(self):
        self.assertEqual(self.decide("sudo cat /etc/shadow"), "allow")
        self.assertEqual(self.decide("sudo find /var -name x"), "allow")
        self.assertEqual(self.decide("sudo /usr/bin/ls /root"), "allow")

    def test_write_args(self):
        for cmd in ("sudo sort -o /etc/x y", "sudo xxd a b", "sudo dmesg -C", "sudo find / -delete"):
            self.assertEqual(self.decide(cmd), "ask", cmd)

    def test_substitutions(self):
        self.assertEqual(self.decide('sudo cat "/x/$(sudo ls /x | head -1)"'), "allow")
        self.assertEqual(self.decide('sudo cat "$(sudo rm -rf /opt/x)"'), "ask")

    def test_wrappers_and_bin_path(self):
        self.writeRules([{"decision": "allow", "kind": "cmd", "match": "sudo chroot /var/tmp/* *$",
                          "session": "*", "path": "/", "env": "*"}])
        self.assertEqual(self.decide("sudo timeout 120 /usr/bin/chroot /var/tmp/r env A=1 x"), "allow")

    def test_env_flags_judge_real_command(self):
        self.writeRules([])
        self.assertEqual(self.decide("sudo -n -E cat /etc/hosts"), "allow")
        self.assertEqual(self.decide("sudo --preserve-env=PATH ls /root"), "allow")
        self.assertEqual(self.decide("sudo -E rm /etc/x"), "ask")
        self.assertEqual(self.decide("sudo -u bob ls"), "ask")

    def test_sudo_rule_needs_sudo_true(self):
        self.writeRules([{"decision": "allow", "kind": "pkill", "match": "foo", "session": "*", "path": "/"}])
        self.assertEqual(self.decide("sudo pkill foo"), "ask")


class TestRules(GuardTest):
    def test_specificity_and_deny(self):
        self.writeRules([
            {"decision": "ask", "kind": "cmd", "match": "sudo foo", "session": "*", "path": "/"},
            {"decision": "allow", "kind": "cmd", "match": "sudo foo", "session": "S", "path": "/"},
        ])
        self.assertEqual(self.decide("sudo foo"), "allow")
        self.assertEqual(self.decide("sudo foo", session="other"), "ask")
        data = storage.loadRules()
        data["rules"].append({"decision": "deny", "kind": "cmd", "match": "sudo **", "session": "*", "path": "/"})
        storage.writeJson(storage.RULES_PATH, data)
        self.assertEqual(self.decide("sudo foo"), "deny")

    def test_glob_semantics(self):
        self.assertTrue(rules.textMatches("a * c", "a b c"))
        self.assertFalse(rules.textMatches("a * c", "a b b c"))
        self.assertTrue(rules.textMatches("a *$", "a b c d"))
        self.assertTrue(rules.textMatches("a ** d", "a b c d"))


class TestLearning(GuardTest):
    def test_approval_is_learned_and_counted(self):
        self.assertEqual(self.pre("sudo rm -rf /opt/x"), "ask")
        self.run_(hook.handlePost, {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "t1",
                                    "session_id": "S", "cwd": "/", "tool_input": {"command": "x"}})
        self.assertEqual([r["match"] for r in storage.loadRules()["rules"]], ["sudo rm -rf /opt/x"])
        self.assertEqual(self.pre("sudo rm -rf /opt/x", tid="t2"), "allow")
        self.assertEqual(storage.loadRules()["rules"][0]["uses"], 1)

    def test_bypass_mode_never_asks(self):
        self.assertIsNone(self.pre("sudo rm -rf /opt/x", permission_mode="bypassPermissions"))

    def test_broken_rules_file_asks_and_is_kept(self):
        with open(storage.RULES_PATH, "w") as f:
            f.write("{broken")
        self.assertEqual(self.pre("ls"), "ask")  # unusable file: ask about everything
        self.assertEqual(self.pre("sudo rm -rf /opt/x"), "ask")
        with open(storage.RULES_PATH) as f:
            self.assertEqual(f.read(), "{broken")


class TestGit(GuardTest):
    def test_keywords(self):
        self.assertEqual(grants.gitAuthFrom("ok lets Commit that"), {"commit"})
        self.assertEqual(grants.gitAuthFrom("Commit that"), set())
        self.assertEqual(grants.gitAuthFrom(grants.stripInjected("ok `Commit*` it")), set())

    def test_decisions(self):
        d = lambda cmd, auth: hook.decide(cmd, "/", "S", storage.emptyRules(), auth)[0]  # noqa: E731
        self.assertEqual(d("git add -A && git commit -m x", {"commit"}), "allow")
        self.assertEqual(d("git commit -m x", set()), "ask")
        self.assertEqual(d("git push -f origin main", {"push"}), "ask")
        self.assertEqual(d("git status && git stash", {"stash"}), "allow")


class TestGitRules(GuardTest):
    def post(self, tid):
        self.run_(hook.handlePost, {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": tid,
                                    "session_id": "S", "cwd": "/", "tool_input": {"command": "x"}})

    def test_unedited_git_proposal_is_not_saved(self):
        self.assertEqual(self.pre("git push origin main"), "ask")
        pending = storage.loadRules()["pending"]
        self.assertEqual([(r["kind"], r["decision"]) for r in pending[0]["rules"]], [("git", "ask")])
        self.post("t1")
        self.assertEqual(storage.loadRules()["rules"], [])

    def test_edited_git_proposal_is_saved_and_applies(self):
        self.assertEqual(self.pre("git push origin main"), "ask")
        data = storage.loadRules()
        data["pending"][0]["rules"][0].update(decision="allow", match="git push origin *")
        storage.writeJson(storage.RULES_PATH, data)
        self.post("t1")
        self.assertEqual([r["match"] for r in storage.loadRules()["rules"]], ["git push origin *"])
        self.assertEqual(self.pre("git push origin dev", tid="t2"), "allow")
        self.assertEqual(self.pre("git push -f origin dev", tid="t3"), "ask")  # 2 words after push: no match

    def test_git_deny_rule(self):
        self.writeRules([{"decision": "deny", "kind": "git", "match": "git push **", "session": "*", "path": "/"}])
        self.assertEqual(hook.decide("git push origin x", "/", "S", storage.loadRules(), {"push"})[0], "deny")


SEED = [{"decision": "allow", "kind": "edit", "match": "{project}/**", "session": "*", "path": "/"},
        {"decision": "allow", "kind": "edit", "match": "re:.*/tmp/.+", "session": "*", "path": "/"}]


class TestSubstitutionQuoting(GuardTest):
    def setUp(self):
        super().setUp()
        self.writeRules([])

    def test_paren_inside_quotes(self):
        cmd = """for d in $(grep -o 'logs: [^)]*' /x/out | cut -d' ' -f2); do echo "== $d"; ls $d; done"""
        self.assertNotEqual(self.decide(cmd), "ask")
        self.assertEqual(self.decide("echo $(echo 'a)b' | rm -rf /etc)"), "ask")  # still judged
        self.assertEqual(self.decide('echo "$(echo ")" ; rm -rf /etc)"'), "ask")

    def test_nested(self):
        self.assertEqual(self.decide("echo $(echo $(rm -rf /etc))"), "ask")


class TestComments(GuardTest):
    def setUp(self):
        super().setUp()
        self.writeRules([])

    def test_apostrophe_in_comment(self):
        cmd = "# it's a comment\ngrep -n foo bar.py | head -3\n# don't \"quote\nrm -rf /etc"
        self.assertEqual(self.decide(cmd), "ask")  # the rm after the comments is still judged
        self.assertNotEqual(self.decide("# it's fine\ngrep -n x y.py | head"), "ask")

    def test_hash_not_a_comment(self):
        self.assertEqual(self.decide("echo a#b; rm -rf /etc"), "ask")
        self.assertEqual(self.decide("echo 'x # y'; rm -rf /etc"), "ask")
        self.assertEqual(self.decide("rm -rf /etc # trailing comment"), "ask")


class TestGitListing(GuardTest):
    def setUp(self):
        super().setUp()
        self.writeRules([])

    def test_read_only_forms(self):
        for c in ("git branch", "git branch --show-current", "git branch -a", "git branch -avv",
                  "git branch --list 'feat/*'", "git branch --contains HEAD", "git tag -l 'v*'",
                  "git remote -v", "git remote get-url origin", "git stash list", "git worktree list"):
            self.assertNotEqual(self.decide(c), "ask", c)

    def test_writing_forms_ask(self):
        for c in ("git branch foo", "git branch -a foo", "git branch -D foo", "git branch -m a b",
                  "git tag v1", "git tag -d v1", "git remote add x y", "git stash", "git stash drop"):
            self.assertEqual(self.decide(c), "ask", c)


class TestXargs(GuardTest):
    def setUp(self):
        super().setUp()
        self.writeRules([])

    def test_inner_judged(self):
        self.assertNotEqual(self.decide("xargs -0 -a list.txt echo hi"), "ask")
        self.assertNotEqual(self.decide("find . | xargs grep foo"), "ask")
        self.assertEqual(self.decide("xargs -0 -a args ./bin/server --port 1"),
                         self.decide("./bin/server --port 1 x"))

    def test_guarded_inner_asks(self):
        for c in ("xargs rm", "xargs -n 1 sudo ls", "xargs -I{} sh -c 'echo {}'", "xargs -a f git push"):
            self.assertEqual(self.decide(c), "ask", c)


class TestFlock(GuardTest):
    def setUp(self):
        super().setUp()
        self.writeRules([])

    def test_harmless_inner(self):
        for c in ('flock /x/lock -c "echo ok" && rm /tmp/x/lock', "flock -n /x/lock ls",
                  "flock -w 5 -E 3 /x/lock -c 'ls /etc'", "ssh h 'flock /m/l -c \"echo ok\" && ls'",
                  "flock 9"):
            self.assertNotEqual(self.decide(c), "ask", c)

    def test_guarded_inner_asks(self):
        for c in ("flock /x/lock rm /etc/foo", "flock -nw 5 /x/lock sudo reboot",
                  "flock /x/lock -c 'rm /etc/foo'", "flock --timeout 5 -- /x/lock git push",
                  "ssh h 'flock /m/l -c \"sudo reboot\"'"):
            self.assertEqual(self.decide(c), "ask", c)


class TestSubstitutionQuoting(GuardTest):
    def setUp(self):
        super().setUp()
        self.writeRules([])

    def test_inert_text_is_not_run(self):
        for c in (r'grep -n "^- \*\*\`fnreplace\|^- \*\*\`fngraph" README.md; git status',
                  r'''grep -aoE "[^\"'\` ]{0,80}(a|b)[^\"'\`]{0,120}" f''',
                  "echo '`sudo reboot`' '$(rm /etc/foo)'", r'echo "\$(sudo reboot)"',
                  "ls # `sudo reboot`\ngit status"):
            self.assertNotEqual(self.decide(c), "ask", c)

    def test_live_substitutions_still_judged(self):
        for c in ('echo "$(sudo reboot)"', "echo `sudo reboot`", "echo \"it's $(sudo reboot)\"",
                  "ls # it's\necho $(sudo reboot)", "echo \"$(grep \"it's\" f)\" $(sudo reboot) 'x'",
                  "echo $'a\\'b' $(sudo reboot) 'x'", "echo \\' $(sudo reboot) \\'",
                  "echo `ls # c` $(sudo reboot)", "echo ${#x} $(sudo reboot)",
                  "echo '$(sudo reboot)' | bash", "bash <<< '$(sudo reboot)'",
                  "find . -exec sh -c '$(sudo reboot)' ';'", "trap 'x=$(sudo reboot)' EXIT"):
            self.assertEqual(self.decide(c), "ask", c)


class TestClaudeFiles(GuardTest):
    """Drives the real Pre/Post handlers around real commands."""

    def setUp(self):
        super().setUp()
        # not under a tmp dir: rm there needs no rule
        self.work = os.path.realpath(tempfile.mkdtemp(prefix=".testwork-", dir=ROOT))
        self.addCleanup(shutil.rmtree, self.work)
        self.n = 0
        self.rules(claude="created")

    def rules(self, **cond):
        kinds = ("rm", "script", "chmod", "edit")
        self.writeRules([{"decision": "allow", "kind": k, "match": self.work + "/**", **cond}
                         for k in kinds if not (k == "rm" and cond["claude"] != "created")])

    def path(self, name):
        return os.path.join(self.work, name)

    def make(self, name, text="echo hi\n"):
        with open(self.path(name), "w") as f:
            f.write(text)

    def call(self, cmd):
        """Pre, run it for real, Post."""
        self.n += 1
        tid = f"t{self.n}"
        decision = self.pre(cmd, tid, cwd=self.work)
        subprocess.run(["bash", "-c", cmd], cwd=self.work, check=True, capture_output=True)
        time.sleep(0.02)
        self.run_(hook.handlePost, {"tool_use_id": tid, "session_id": "S"})
        return decision

    def ask(self, cmd):
        return self.decide(cmd, cwd=self.work) == "ask"

    def test_created_then_changed_by_calls(self):
        self.call("echo 'echo a' > a.sh")
        for cmd in ("rm a.sh", "bash a.sh", "chmod +x a.sh"):
            self.assertEqual(self.decide(cmd, cwd=self.work), "allow", cmd)
        self.call("""python3 -c "open('a.sh','a').write('echo b')" """)
        self.call("sed -i s/a/c/ a.sh")
        self.assertEqual(self.decide("rm a.sh", cwd=self.work), "allow")
        self.assertEqual(self.decide("chmod +x a.sh && bash a.sh", cwd=self.work), "allow")

    def test_my_files_stay_mine(self):
        self.make("mine.sh")
        self.call("sed -i s/hi/yo/ mine.sh")  # a new inode, but it existed before
        self.assertTrue(self.ask("rm mine.sh"))
        self.assertTrue(self.ask("bash mine.sh"))
        time.sleep(0.1)
        self.call("""python3 -c "import os; os.rename('mine.sh','moved.sh')" """)
        self.assertTrue(self.ask("rm moved.sh"))  # older creation time

    def test_changed_outside_a_call(self):
        self.call("echo x > a.txt")
        with open(self.path("a.txt"), "a") as f:
            f.write("my note")
        self.assertTrue(self.ask("rm a.txt"))
        self.call("echo more >> a.txt")
        self.assertTrue(self.ask("rm a.txt"))

    def test_outside_content(self):
        self.make("src", "echo hi\n")
        self.call("cp src copy.sh")
        self.assertTrue(self.ask("rm copy.sh"))
        self.call("echo 'echo a' > a.sh")
        self.assertTrue(self.ask("cp src a.sh && bash a.sh"))
        self.assertTrue(self.ask("cat src > a.sh && bash a.sh"))
        self.assertTrue(self.ask("cat src >> a.sh; rm a.sh"))
        self.call("cp src a.sh")
        self.assertTrue(self.ask("bash a.sh"))

    def test_other_session_and_plain_files_only(self):
        self.call("echo x > a.txt; mkdir d; ln -s a.txt link")
        self.assertEqual(self.decide("rm a.txt", cwd=self.work, session="other"), "ask")
        for cmd in ("rm link", "rm -r d", "rm *.txt", "sudo rm a.txt"):
            self.assertTrue(self.ask(cmd), cmd)

    def test_within_and_any_content(self):
        self.call("echo x > a.log")
        self.rules(claude="created", within="1h")
        self.assertFalse(self.ask("rm a.log"))
        self.rules(claude="created", within="0s")
        self.assertTrue(self.ask("rm a.log"))
        self.make("b", "")
        with open(self.path("a.log"), "a") as f:  # a background job writing later
            f.write("output")
        self.writeRules([{"decision": "allow", "kind": "rm", "match": "**", "claude": "created",
                          "anyContent": True}])
        self.assertFalse(self.ask("rm a.log"))
        self.assertTrue(self.ask("rm b"))

    def test_match_path_and_defer(self):
        self.call("echo 'echo a' > a.sh; echo x > b.txt")
        self.writeRules([{"decision": "defer", "kind": "script", "match": "**/*.sh",
                          "claude": "created"},
                         {"decision": "allow", "kind": "rm", "match": "**/*.log", "claude": "created"}])
        self.assertIsNone(self.decide("bash a.sh", cwd=self.work))
        self.assertTrue(self.ask("rm b.txt"))

    def test_risky_scripts(self):
        for i, body in enumerate(("sudo reboot", "rm -rf ~/x", "git push -f", "shutil.rmtree(p)")):
            self.call(f"echo '{body}' > r{i}.sh")
            self.assertTrue(self.ask(f"bash r{i}.sh"), body)
        self.call("echo 'rm -rf /tmp/x' > ok.sh")
        self.assertFalse(self.ask("bash ok.sh"))

    def test_edit_tool(self):
        self.n += 1
        d = {"tool_use_id": "w", "session_id": "S", "cwd": self.work}
        self.run_(hook.handlePre, {**d, "tool_name": "Write",
                                   "tool_input": {"file_path": self.path("n.md")}})
        self.make("n.md")
        self.run_(hook.handlePost, d)
        self.assertEqual(hook.decideEdit("Edit", self.path("n.md"), "/", "S")[0], "allow")
        self.make("other.md")
        self.assertEqual(hook.decideEdit("Edit", self.path("other.md"), "/", "S")[0], "ask")

    def test_approved_script_counts_as_edited(self):
        self.rules(claude="edited")
        self.make("s.sh")
        self.assertTrue(self.ask("bash s.sh"))
        self.assertEqual(self.call("bash s.sh"), "ask")  # it ran: approved
        self.call("echo 'echo more' >> s.sh")
        self.assertFalse(self.ask("bash s.sh"))
        self.assertTrue(self.ask("rm s.sh"))

    def test_bad_rules_rejected(self):
        for bad in ({"kind": "rm"}, {"kind": "rm", "claude": "edited"}, {"kind": "cmd", "claude": "created"},
                    {"kind": "script", "within": "1h"}, {"kind": "script", "claude": "created", "within": "soon"}):
            self.writeRules([{"decision": "allow", "match": "x", **bad}])
            with self.assertRaises(storage.RulesFileError, msg=bad):
                storage.loadRules()


class TestEdit(GuardTest):
    def setUp(self):
        super().setUp()
        self.proj = tempfile.mkdtemp(prefix="zag-proj-")
        with open(os.path.join(self.proj, "a.txt"), "w"):
            pass
        self.writeRules(SEED + [{"decision": "ask", "kind": "edit", "match": "**/.env", "session": "*", "path": "/"},
                                {"decision": "deny", "kind": "edit", "match": "{home}/.ssh/**", "sudo": True,
                                 "session": "*", "path": "/", "env": "*"}])

    def d(self, cmd):
        return self.decide(cmd, cwd=self.proj)

    def tool(self, path, name="Edit"):
        return hook.decideEdit(name, path, self.proj, "S", storage.loadRules())[0]

    def test_tools(self):
        self.assertEqual(self.tool(os.path.join(self.proj, "a.txt")), "allow")
        self.assertEqual(self.tool("/etc/hosts", "Write"), "ask")
        self.assertEqual(self.tool(os.path.join(self.proj, ".env")), "ask")  # ask wins the tie
        self.assertEqual(self.tool(os.path.expanduser("~/.ssh/config")), "deny")

    def test_bash_editors(self):
        for c in ["sed -i 's/a/b/' a.txt", "sed -i.bak -e s/a/b/ a.txt", "perl -pi -e 's/a/b/' a.txt",
                  "echo x > a.txt", "echo x >> new.txt 2>&1", "ls | tee -a a.txt", "echo x > /tmp/q/r",
                  "sed -i s/a/b/ *.txt"]:
            self.assertEqual(self.d(c), "allow", c)
        for c in ["sed -i s/a/b/ /etc/hosts", "echo x > /etc/x", "ls | tee /etc/x",
                  "sed -i 's/a/b/e' a.txt", "perl -pi -e 'system(\"id\")' a.txt",
                  "sudo sed -i s/a/b/ a.txt", "sed -i s/a/b/ $X"]:
            self.assertIn(self.d(c), ("ask", None), c)
        self.assertEqual(self.d("sudo sed -i s/a/b/ a.txt"), "ask")  # seed has no sudo: true
        self.assertEqual(self.d("echo x > ~/.ssh/authorized_keys"), "deny")
        self.assertIsNone(self.d("sed s/a/b/ a.txt"))  # no -i: not an edit, left to settings
        self.assertIsNone(self.d("make 2>&1 >/dev/null"))  # no file written: left to settings

    def test_symlink_judged_by_target(self):
        link = os.path.join(self.proj, "hosts")
        os.symlink("/etc/hosts", link)
        self.assertEqual(self.d("echo x > hosts"), "ask")

    def test_rule_through_symlinked_folder(self):
        real = tempfile.mkdtemp(prefix="zag-real-")
        link = os.path.join(self.dir, "docs")
        os.symlink(real, link)
        self.writeRules([{"decision": "allow", "kind": "edit", "match": link + "/**", "session": "*", "path": "/"}])
        self.assertEqual(self.tool(os.path.join(link, "a.md")), "allow")
        self.assertEqual(self.tool(os.path.join(real, "a.md")), "allow")

    def test_proposals(self):
        _, _, props = hook.decide("echo x > /etc/foo/bar", self.proj, "S", storage.loadRules())
        self.assertEqual([p["match"] for p in props], ["/etc/foo/*"])
        _, _, props = hook.decide("sed -i s/a/b/ /opt/x/1 /opt/x/2", self.proj, "S", storage.loadRules())
        self.assertEqual(len(props), 1)


class TestPromptGrants(GuardTest):
    def prompt(self, text):
        return self.run_(grants.handlePrompt, {"prompt": text, "session_id": "S"})

    def test_markers_only_prompt_is_blocked_and_recorded(self):
        out = self.prompt("Commit* [docker run*$]*")
        self.assertEqual(out["decision"], "block")
        g = storage.loadRules()["grants"]["S"]
        self.assertEqual((g["git"], g["cmds"]), (["commit"], ["docker run*$"]))
        self.assertEqual(self.decide("docker run --rm alpine ls"), "allow")
        self.prompt("[docker run*$]-* Commit-*")
        self.assertNotIn("S", storage.loadRules().get("grants", {}))

    def test_sentence_start_keyword_blocks(self):
        self.assertEqual(self.prompt("Push that please")["decision"], "block")
        self.assertIsNone(self.prompt("hello there"))

    def writeTranscript(self, *labels, after=None):
        path = os.path.join(self.dir, "t.jsonl")
        recs = [{"type": "user", "message": {"content": "do the thing"}},
                {"type": "assistant", "message": {"content": [
                    {"type": "tool_use", "name": "mcp__ccd_turn__wrap_up",
                     "input": {"recap": "x", "actions": [{"label": l} for l in labels]}}]}},
                {"type": "user", "message": {"content": [{"type": "tool_result", "content": "ok"}]}}]
        if after:
            recs.append({"type": "user", "message": {"content": after}})
        with open(path, "w") as f:
            f.write("\n".join(json.dumps(r) for r in recs))
        return path

    def test_button_click_is_not_sentence_start(self):
        path = self.writeTranscript("Commit and push", "Not yet")
        out = self.run_(grants.handlePrompt, {"prompt": "Commit and push", "session_id": "S",
                                              "transcript_path": path})
        self.assertIsNone(out)
        out = self.run_(grants.handlePrompt, {"prompt": "Commit this now", "session_id": "S",
                                              "transcript_path": path})
        self.assertEqual(out["decision"], "block")

    def test_button_click_authorizes(self):
        path = self.writeTranscript("Commit it", after="Commit it")
        self.assertEqual(grants.lastUserPrompt(path), ("Commit it", True))
        self.assertEqual(grants.gitAuthFrom(*grants.lastUserPrompt(path)), {"commit"})
        path = self.writeTranscript("Commit it", after="Commit something else")
        self.assertEqual(grants.gitAuthFrom(*grants.lastUserPrompt(path)), set())

    def test_code_spans_ignored(self):
        self.assertIsNone(self.prompt("eg `[a]* Commit*`"))


class TestStorage(GuardTest):
    def old(self, match, **kw):
        return {"decision": "allow", "kind": "cmd", "match": match, "session": "S", "path": "/p",
                "env": "host", "at": "2020-01-01 00:00:00", **kw}

    def test_archive_and_revive(self):
        self.writeRules([self.old("sudo a"), self.old("sudo b *$")])
        os.remove(storage.MAINT_STAMP)
        with storage.Lock():
            storage.saveRules(storage.loadRules())
        self.assertEqual([r["match"] for r in storage.loadArchive()], ["sudo a"])
        d = hook.decide("sudo a", "/p", "S", storage.loadRules())[0]
        self.assertEqual(d, "allow")
        storage.reviveRules(list(rules.REVIVED))
        self.assertEqual(storage.loadArchive(), [])
        self.assertIn("sudo a", [r["match"] for r in storage.loadRules()["rules"]])

    def test_folder_files_and_superseded(self):
        many = [self.old(f"sudo x{i}", at=time.strftime("%Y-%m-%d %H:%M:%S")) for i in range(storage.SPLIT_MIN)]
        many.append(self.old("sudo x*", at=time.strftime("%Y-%m-%d %H:%M:%S")))
        self.writeRules(many)
        os.remove(storage.MAINT_STAMP)
        with storage.Lock():
            storage.saveRules(storage.loadRules())
        self.assertEqual(len(storage.folderFiles()), 1)
        with open(storage.RULES_PATH) as f:
            self.assertEqual(json.load(f)["rules"], [])
        loaded = storage.loadRules()["rules"]
        self.assertEqual(len(loaded), storage.SPLIT_MIN + 1)
        self.assertEqual(sum(1 for r in loaded if r.get("supersededBy") == "sudo x*"), storage.SPLIT_MIN)


class TestConfig(unittest.TestCase):
    def guard(self, cfg, cmd):
        d = tempfile.mkdtemp(prefix="zag-cfg-")
        with open(os.path.join(d, "config.json"), "w") as f:
            f.write(cfg)
        out = subprocess.run([sys.executable, "-I", ENTRY, "--test", cmd], capture_output=True, text=True,
                             env={**os.environ, "ZAG_CONFIG": d}).stdout
        return out.split(" |")[0]

    def test_extend_read_only_sudo(self):
        self.assertEqual(self.guard('{"readOnlySudo": ["gdb"]}', "sudo gdb -p 1"), "allow")
        self.assertEqual(self.guard("{}", "sudo gdb -p 1"), "ask")

    def test_starter_config(self):
        cfg = os.path.join(ROOT, "examples", "config")
        tmp = tempfile.mkdtemp(prefix="zag-starter-")
        for name in ("config.json", "rules.json"):
            with open(os.path.join(cfg, name)) as src, open(os.path.join(tmp, name), "w") as dst:
                dst.write(src.read())
        cases = {
            "rm -rf ~": "deny", "sudo rm -rf /": "deny", "rm -rf /etc/": "deny", "rm -rf /usr/*": "deny",
            "sudo rm --no-preserve-root -rf /x": "deny", "sudo find / -name x -delete": "deny",
            "sudo mkfs.ext4 /dev/sdb1": "deny", "sudo dd if=x of=/dev/sda": "deny",
            "sudo fdisk /dev/sda": "deny", "sudo fdisk -l": "ask", "sudo fdisk -l /dev/sda": "ask",
            "sudo sfdisk /dev/sda": "deny", "sudo sfdisk -d /dev/sda": "ask",
            "sudo parted /dev/sda mklabel gpt": "deny", "sudo parted -l": "ask",
            "sudo parted -s /dev/sda unit MiB print": "ask", "sudo parted /dev/sda print free": "ask",
            "sudo sgdisk -Z /dev/sda": "deny", "sudo sgdisk -p /dev/sda": "ask",
            "sudo wipefs -a /dev/sda1": "deny", "sudo wipefs /dev/sda1": "ask", "sudo wipefs -n -a /dev/sda1": "ask",
            "sudo chown -R me /etc": "deny", "rm -rf /tmp/x": "allow", "sudo find /var -name x": "allow",
            "rm -rf /opt/x": "ask", "sudo chown -R me /opt/x": "ask", "sudo dd if=/dev/sda of=/tmp/img": "ask",
        }
        for cmd, want in cases.items():
            out = subprocess.run([sys.executable, "-I", ENTRY, "--test", cmd], capture_output=True, text=True,
                                 env={**os.environ, "ZAG_CONFIG": tmp}).stdout
            self.assertEqual(out.split(" |")[0], want, cmd)

    def test_bad_config_asks(self):
        self.assertEqual(self.guard('{"readOnlySudo": "gdb"}', "sudo ls"), "ask")


if __name__ == "__main__":
    unittest.main()
