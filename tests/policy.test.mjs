/**
 * 引擎的契约测试。跑法：node src/cli.mjs selftest
 *
 * 保护力度的核心断言只有一条：**受保护范围只覆盖到 depth 指定的层数**，
 * 更深的目标必须放行 —— 这样"删错一项"只伤一项，不会带走整棵项目树。
 *
 * 注意：测试用自己的一份规则夹具（TEST_RULES），不依赖生产默认值 ——
 * 生产默认值是空的（受保护路径属于部署配置，写在 guard.json 里）。
 */

import { DEFAULT_RULES, evaluate, evaluateTargets } from "../src/policy.mjs";

/** 测试用的通用路径，不指向任何真实位置。 */
const WORKSPACE = "D:\\ws";

const TEST_RULES = {
  ...DEFAULT_RULES,
  protectedRoots: [{ path: WORKSPACE, depth: 1, note: "test fixture" }],
};

/** 把受保护根整体调到某个力度，用来验证"一个数字调力度"。 */
function withDepth(depth) {
  return {
    ...TEST_RULES,
    protectedRoots: TEST_RULES.protectedRoots.map((r) => ({ ...r, depth })),
  };
}

export function run() {
  /** [名称, 命令, 期望裁决, 期望规则] */
  const textCases = [
    ["工作区根", `Remove-Item '${WORKSPACE}' -Recurse -Force`, "block", "protected-root"],
    ["工作区第一层", `Remove-Item '${WORKSPACE}\\tools' -Recurse -Force`, "block", "protected-depth"],
    ["工作区第二层（刻意不拦）", `Remove-Item '${WORKSPACE}\\tools\\sub' -Recurse -Force -ErrorAction Stop`, "warn", "recursive-absolute"],
    ["工作区更深一层（刻意不拦）", `Remove-Item '${WORKSPACE}\\tools\\a\\b\\c' -Recurse -Force -ErrorAction Stop`, "warn", "recursive-absolute"],
    ["卷根", 'Remove-Item "E:\\" -Recurse -Force', "block", "volume-root"],
    ["表外路径的顶层目录（不拦）", "Remove-Item 'E:\\scratch' -Recurse -Force", "warn", "recursive-absolute"],
    ["含 .. 的路径", "Remove-Item 'D:\\work\\a\\..\\b' -Recurse", "block", "dotdot"],
    ["rm -rf /", "rm -rf /", "block", "root-target"],
    [
      "2026-09-15 误删原文（变量被 bash 吃掉）",
      'cd /d/ZCodeprojecttt\npowershell -NoProfile -Command "\n$new = \'x\'\nif (Test-Path \\"D:\\ZCodeprojecttt\\\\$new\\") { Remove-Item \\"D:\\ZCodeprojecttt\\\\$new\\" -Recurse -Force }"',
      "block",
      "var-in-destructive",
    ],
    // ---- 受保护树内递归删除必须上膛（unarmed-recursive） ----
    ["受保护树内递归、没上膛（拦）", `Remove-Item '${WORKSPACE}\\tools\\sub' -Recurse -Force`, "block", "unarmed-recursive"],
    ["受保护树内递归、上膛（放行提示）", `Remove-Item '${WORKSPACE}\\tools\\sub' -Recurse -Force -ErrorAction Stop`, "warn", "recursive-absolute"],
    ["-EA 别名也算上膛", `Remove-Item '${WORKSPACE}\\tools\\sub' -Recurse -EA Stop`, "warn", "recursive-absolute"],
    ["-ErrorAction:Stop 冒号写法也算上膛", `Remove-Item '${WORKSPACE}\\tools\\sub' -Recurse -ErrorAction:Stop`, "warn", "recursive-absolute"],
    ["受保护树外递归、没上膛（不升级，仍只是提示）", `Remove-Item 'E:\\scratch' -Recurse`, "warn", "recursive-absolute"],
    ["受保护根自己、没上膛 —— 先按受保护范围拦", `Remove-Item '${WORKSPACE}' -Recurse`, "block", "protected-root"],
    ["bash 的 rm 没有上膛这回事 —— 只是提示，不被 unarmed-recursive 拦", `rm -rf /tmp/build`, "warn", "recursive-absolute"],
    ["普通删除（放行）", "Remove-Item 'D:\\work\\build' -ErrorAction SilentlyContinue", "allow", null],
    ["无关命令（放行）", "git status --short", "allow", null],
    ["空命令（放行）", "", "allow", null],
  ];

  const lines = [];
  let pass = 0;
  let total = 0;

  function check(name, gotVerdict, gotRule, wantVerdict, wantRule) {
    total += 1;
    const ok = gotVerdict === wantVerdict && (wantRule === null || gotRule === wantRule);
    if (ok) pass += 1;
    lines.push(
      `${ok ? "PASS" : "FAIL"}  ${name}  -> ${gotVerdict}/${gotRule ?? "-"}` +
        (ok ? "" : ` （期望 ${wantVerdict}/${wantRule ?? "-"}）`)
    );
  }

  for (const [name, command, wantVerdict, wantRule] of textCases) {
    const v = evaluate({ command }, TEST_RULES);
    check(name, v.verdict, v.matched, wantVerdict, wantRule);
  }

  // ---- POSIX（macOS/Linux）路径：分隔符必须同时认 "/" ----
  const posixRules = {
    ...DEFAULT_RULES,
    protectedRoots: [{ path: "/tmp/ws", depth: 1 }],
  };
  const posixCases = [
    ["POSIX 受保护根", "rm -rf /tmp/ws", "block", "protected-root"],
    ["POSIX 第一层", "rm -rf /tmp/ws/proj", "block", "protected-depth"],
    ["POSIX 第二层（刻意不拦）", "rm -rf /tmp/ws/proj/src", "warn", "recursive-absolute"],
    ["裸 ..", "rm -rf ..", "block", "dotdot"],
    ["../x", "rm -rf ../x", "block", "dotdot"],
    ["git clean -fdx（无路径，清 cwd）", "git clean -fdx", "block", "cwd-destructive"],
    ["git clean --force（无路径）", "git clean --force", "block", "cwd-destructive"],
    ["相对目录（放行）", "rm -rf ./build", "allow", null],
  ];
  for (const [name, command, wantVerdict, wantRule] of posixCases) {
    const v = evaluate({ command, shell: "bash" }, posixRules);
    check(name, v.verdict, v.matched, wantVerdict, wantRule);
  }

  // ---- 分段与引号屏蔽：别把"别处的东西"算到这条命令头上 ----
  const segCases = [
    ["提交信息里出现删除字样（不该当命令）", 'git commit -m "fix: describe git clean -fdx behaviour"', "allow", null],
    ["echo 里的删除字样（不该当命令）", 'echo "rm -rf /"', "allow", null],
    ["别的段有变量，不牵连本段的 rm", 'export PATH="$HOME/bin:$PATH"; rm -rf /tmp/build', "warn", "recursive-absolute"],
    ["嵌套 shell 里的根删除（引号内仍是命令）", 'bash -c "rm -rf /"', "block", "root-target"],
    ["&& 串起来的危险命令要拦", 'cd /tmp && rm -rf /tmp/ws', "block", "protected-root"],
    ["注释里的删除字样（不该当命令）", '# rm -rf /\ngit status', "allow", null],
  ];
  for (const [name, command, wantVerdict, wantRule] of segCases) {
    const v = evaluate({ command, shell: "bash" }, posixRules);
    check(name, v.verdict, v.matched, wantVerdict, wantRule);
  }

  // ---- 力度就是一个数字 ----
  const dial = [
    ["力度=0：第一层不再被拦", 0, `${WORKSPACE}\\tools`, "warn"],
    ["力度=1：第一层被拦", 1, `${WORKSPACE}\\tools`, "block"],
    ["力度=2：第二层被拦", 2, `${WORKSPACE}\\tools\\sub`, "block"],
    ["力度=3：第三层被拦", 3, `${WORKSPACE}\\tools\\a\\b`, "block"],
  ];
  for (const [name, depth, target, want] of dial) {
    const v = evaluate({ command: `Remove-Item '${target}' -Recurse -Force -ErrorAction Stop` }, withDepth(depth));
    check(name, v.verdict, v.matched, want, want === "block" ? v.matched : null);
  }

  // 力度=-1：整棵子树（不可再生数据用这个）
  const deep = evaluate(
    { command: `Remove-Item '${WORKSPACE}\\tools\\a\\b\\c' -Recurse -Force` },
    withDepth(-1)
  );
  check("力度=-1：任意深度都被拦", deep.verdict, deep.matched, "block", "protected-depth");

  // 条目自带的 depth 覆盖 defaultDepth
  const mixed = {
    ...TEST_RULES,
    defaultDepth: 1,
    protectedRoots: [{ path: WORKSPACE, depth: 0 }],
  };
  const m = evaluate({ command: `Remove-Item '${WORKSPACE}\\tools' -Recurse -Force -ErrorAction Stop` }, mixed);
  check("条目自带 depth=0 覆盖 defaultDepth", m.verdict, m.matched, "warn", null);

  // ---- 结构化核心：命令已解析过的调用方走这条 ----
  const structured = [
    ["结构化 · 工作区根", { verb: "Remove-Item", targets: [WORKSPACE], recursive: true }, "block"],
    ["结构化 · 第一层", { verb: "Remove-Item", targets: [`${WORKSPACE}\\tools`], recursive: true }, "block"],
    ["结构化 · 第二层", { verb: "Remove-Item", targets: [`${WORKSPACE}\\tools\\sub`], recursive: true }, "warn"],
    ["结构化 · 变量拼路径", { verb: "Remove-Item", targets: [`${WORKSPACE}\\x`], recursive: true, usesVariable: true }, "block"],
  ];
  for (const [name, input, want] of structured) {
    const v = evaluateTargets(input, TEST_RULES);
    check(name, v.verdict, v.matched, want, null);
  }

  return { pass, total, lines };
}