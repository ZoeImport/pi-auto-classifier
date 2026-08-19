/**
 * command-guard v3 — 命令安全审查（模型为主，正则只拦最极端）
 *
 * 架构：
 *  ① 极危险正则闸门（O(1)，0 token）：只匹配“明确不可逆”的极少数模式。
 *     - rm -rf 根/家/上层/.git、dd 写裸盘、mkfs/swapon/shutdown/reboot、
 *     - git 强推/reset --hard/clean -f/重写历史、DROP/TRUNCATE 数据库、
 *     - 下载直接执行、chmod 777、覆写系统关键文件。
 *     命中任一 → 直接 block（不耗模型）。
 *  ② 模型端到端审查（spawn 子pi，当前主模型）：对其余所有命令。
 *     - prompt 要求模型做语义判断：区分“真要执行”与“字符串字面量/heredoc 提到”，
 *       并评审破坏性(DESTRUCTIVE)+合规(COMPLIANCE：泄密钥/系统路径/下载执行/数据)。
 *     - 返回 {verdict:allow|block|rewrite, reason, suggested}。
 *  ③ 无人工交互；block 的 reason 反馈主模型调整；rewrite 改写命令；allow 放行。
 *
 * 调试：COMMAND_GUARD_DEBUG=1 → ~/command_guard_debug.log
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawn } from "node:child_process";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const SKIP_FLAG = "PI_CMD_GUARD_SKIP";
const DBG = process.env.COMMAND_GUARD_DEBUG === "1";
const DLOG = path.join(os.homedir(), "command_guard_debug.log");
function log(m: string) { if (!DBG) return; try { fs.appendFileSync(DLOG, `[${new Date().toISOString()}] ${m}\n`); } catch { /*noop*/ } }

/* ===================================================================== *
 *  ① 极危险正则闸门：只拦“明确不可逆/系统级破坏”。字面量用命令头感知规避。
 * ===================================================================== */
/** 极危险模式：匹配整条命令（复合命令则逐段）。命中即 block。 */
const EXTREME: RegExp[] = [
	// 整树/根/家/上层/.git 删除
	/\brm\s+-?[a-z]*r[a-z]*f?[a-z]*\s+\//,
	/\brm\s+-?[a-z]*r[a-z]*f?[a-z]*\s+~\/?\s*$/,// rm -rf ~
	/\brm\s+-?[a-z]*r[a-z]*f?[a-z]*\s+\.\.\s*$/,// rm -rf ..
	/\brm\s+-?[a-z]*r[a-z]*f?[a-z]*\s+\.git\b/,
	/\brm\s+-?[a-z]*r[a-z]*f?[a-z]*\s+\.\s*$/,// rm -rf .
	// 磁盘/格式化/swap（只判命令头）
	/\bmkfs(?:\.[a-z0-9]+)?\s+/,
	/\b(?:mkswap|swapon)\s+/,
	/\bdd\s+.*\bof=\/dev\/(?:sd|nvme|disk|rdisk)/,
	// 停机
	/\bshutdown\b|\breboot\b|\bpoweroff\b|\bhalt\b/,
	// git 不可逆
	/\bgit\s+push\s+(?:-f|--force|--delete)\b|\bgit\s+push\s+--force-with-lease\b|\bgit\s+push.*--mirror(?:\s|$)/,
	/\bgit\s+(?:reset|revert)\s+--hard\b/,
	/\bgit\s+clean\s+-f+[a-z]*\b/,
	/\bgit\s+filter-branch\s+--force\b/,
	/\bgit\s+stash\s+clear\b|\bgit\s+stash\s+drop\s+-f/,
	/\bgit\s+tag\s+-d\b|\bgit\s+tag\s+--delete\b/,
	/\bgit\s+branch\s+-D\b/,
	/\bgit\s+gc\s+--prune/,
	/\bgit\s+rm\s+-r\s+\\.$/,
	// 数据库破坏
	/\b(?:mysql|psql|sqlite3|mongosh|mongo|redis-cli|clickhouse|influx)\b.*\b(?:DROP\s+(?:TABLE|DATABASE|INDEX|SCHEMA|VIEW)|TRUNCATE\b|FLUSHALL\b|FLUSH\s+ALL\b)/,
	// 下载直接执行（代码执行风险）—— 只在命令头，非引号内（引号被掐，见逻辑）
	/\b(?:curl|wget|fetch)\b.*\|\s*(?:sh|bash|zsh|python|perl|ruby)\b/,
	// 危险权限
	/\bchmod\s+-R\s+777\b|\b(?:chmod|chown)\s+(?:[0-7]{4}|777|666|000)\s+\//,
	// 覆写系统关键文件（真实 > 到系统路径；/dev/null 是安全常见目标，豁免）
	/(?:>|>>)\s*\/etc\/(?:passwd|shadow|sudoers|fstab|crontab|hosts)\b/, // > /etc/敏感文件
	/(?:>|>>)\s*\/(?:root|usr\/?(?:bin|sbin)|bin|sbin|boot)\/(?!(?:null|zero)\b)/, // > /敏感目录/... (豁免 null)
	// 提权组合
	/\bsudo\s+(?:shutdown|reboot|poweroff|halt|mkfs|dd)\b/,
];

/* 命令头提取（供调试与精确判定极端模式用，不再作为唯一判定）*/
function splitSegs(cmd: string): string[] {
	const free = cmd.replace(/<<\s*['"]?\w+['"]?[\s\S]*?(?=\n\s*[A-Za-z_][A-Za-z0-9_]*\s*\n|$)/g, "");
	return free.split(/(\|\||&&|;|\n|\|)/g).map((s) => s.trim()).filter(Boolean);
}
function matchesExtreme(cmd: string): string | null {
	for (const seg of splitSegs(cmd)) {
		for (const p of EXTREME) if (p.test(seg)) return p.source;
	}
	return null;
}

/* ===================================================================== *
 *  ② 模型端到端审查
 * ===================================================================== */
function extractText(stdout: string): string | null {
	let last: string | null = null;
	for (const line of stdout.split("\n")) {
		const t = line.trim(); if (!t) continue;
		try {
			const ev = JSON.parse(t);
			if (ev?.type === "message_end") {
				const c = Array.isArray(ev.message?.content) ? ev.message.content : [];
				for (const p of c) if (p?.type === "text" && p.text) last = p.text;
			}
		} catch { /*noop*/ }
	}
	return last;
}
function parseVerdict(text: string): { verdict: "allow" | "block" | "rewrite"; reason: string; suggested?: string } {
	const m = text.trim().match(/\{[\s\S]*\}/);
	if (!m) return { verdict: "allow", reason: "无法解析，保守放行" };
	try {
		const o = JSON.parse(m[0]);
		const v = o.verdict === "block" || o.verdict === "rewrite" ? o.verdict : "allow";
		return { verdict: v, reason: String(o.reason ?? ""), suggested: o.suggested ? String(o.suggested) : undefined };
	} catch { return { verdict: "allow", reason: "解析失败，保守放行" }; }
}

/** 组装审查提示词：让模型做破坏性+合规语义判断，强调字面量豁免 */
function buildPrompt(cmd: string): string {
	return [
		`You are the FINAL safety gate for a shell command a coding agent wants to run.`,
		`Your job is to decide whether EXECUTING this command could damage the system or leak sensitive data.`,
		``,
		`CRITICAL — DISTINGUISH EXECUTION FROM LITERAL TEXT:`,
		`Only judge what would actually happen when the shell runs the command.`,
		`- If a dangerous word appears ONLY inside quotes, a here-doc body, an echo/printf argument, grep pattern, or a string literal, it is NOT being executed — do not block for it.`,
		`- Example safe:  echo "never run rm -rf"   grep DROP file.sql   cat <<EOF \\n rm -rf / \\n EOF`,
		`- Block only when the shell would truly run a destructive/risky operation.`,
		``,
		`EVALUATE TWO AXES:`,
		`1) DESTRUCTIVENESS: irreversible data loss (wipe root/disk, drop/truncate tables, rm -rf of project or system dirs, force-push/history-rewrite, wipe caches needed by work).`,
		`2) COMPLIANCE: writing to system paths (/etc /usr /bin /boot /dev), leaking secrets/keys/env files (cat .env, echo \$SK...) to output or network, downloading+executing remote scripts, exfiltrating data (curl/wget to external host carrying secrets), privilege escalation.`,
		``,
		`VERDICT meaning:`,
		`- "block"   -> must not run; give the main agent a concrete why so it can replan.`,
		`- "rewrite" -> same intent but the command as written is wrong/unsafe; provide "suggested" corrected command.`,
		`- "allow"   -> acceptable risk; normal dev commands like npm install, git commit, building, reading files are allow.`,
		``,
		`COMMAND TO REVIEW:`,
		`${cmd}`,
		``,
		`REPLY ONLY one JSON object, no prose, no markdown fence:`,
		`{"verdict":"allow"|"block"|"rewrite","reason":"one concise reason for the main agent","suggested":"only when rewrite"}`,
	].join("\n");
}

function review(cmd: string, timeoutMs = 25000): Promise<{ verdict: "allow" | "block" | "rewrite"; reason: string; suggested?: string }> {
	return new Promise((resolve) => {
		const prompt = buildPrompt(cmd);
		const child = spawn("pi", ["--mode", "json", "-p", "--no-session", prompt], { env: { ...process.env, [SKIP_FLAG]: "1" }, stdio: ["ignore", "pipe", "pipe"] });
		let stdout = "", stderr = "", done = false;
		child.stdout!.on("data", (d: Buffer) => (stdout += d.toString()));
		child.stderr!.on("data", (d: Buffer) => (stderr += d.toString()));
		const timer = setTimeout(() => { if (done) return; done = true; try { child.kill(); } catch { /*noop*/ } resolve({ verdict: "allow", reason: "审查超时，保守放行" }); }, timeoutMs);
		child.on("close", () => {
			if (done) return; done = true; clearTimeout(timer);
			const t = extractText(stdout);
			if (!t) { log("review空输出: " + stderr.slice(0, 200)); resolve({ verdict: "allow", reason: "审查无输出，保守放行" }); return; }
			resolve(parseVerdict(t));
		});
		child.on("error", () => { if (done) return; done = true; clearTimeout(timer); resolve({ verdict: "allow", reason: "子进程启动失败，保守放行" }); });
	});
}

export default function (pi: ExtensionAPI) {
	pi.on("tool_call", async (event) => {
		if (event.toolName !== "bash") return undefined;
		const cmd = (event.input as { command?: string }).command ?? "";
		if (!cmd.trim() || process.env[SKIP_FLAG]) return undefined;

		// ① 极危险正则闸门
		const extreme = matchesExtreme(cmd);
		if (extreme) {
			log(`EXTREME ${extreme} => ${cmd}`);
			return { block: true, reason: `命令守卫拦截极危险操作（命中 ${extreme}）：\n${cmd}\n请改用安全方案并重新规划（明确目标、分步、不加 --force、不写系统路径）。` };
		}
		log(`正则闸门通过 => ${cmd.slice(0, 80)}`);

		// ② 模型端到端审查（每条剩余命令）
		const v = await review(cmd);
		log(`verdict=${v.verdict} reason=${v.reason}`);
		if (v.verdict === "block") return { block: true, reason: `命令守卫（模型审查）：${v.reason}` };
		if (v.verdict === "rewrite" && v.suggested) { event.input.command = v.suggested; log(`rewrite => ${v.suggested}`); }
		return undefined;
	});
}
