#!/usr/bin/env node
// check_template_symbols.mjs —— Vue SFC 模板符号静态检查（防复发沉淀）。
//
// 背景：Risk.vue 模板调用 riskClass() 但 script 未定义 → Vite 构建全绿，
// 运行时首次渲染 outcome 时 ReferenceError → 组件崩溃页面冻结。
// 此类"模板引用未定义符号"构建期无法发现，必须静态扫描。
//
// 规则：提取每个 .vue 模板表达式中的函数调用名（{{ f(...) }}、:attr="f(...)"、
// v-if="f(...)" 等），与 script setup 定义的函数/变量 + import 绑定 + v-for
// 局部变量对比；未定义且不在白名单 → 报错退出 1。
//
// 用法：node scripts/check_template_symbols.mjs [frontend/src 目录]

import { readFileSync, readdirSync, statSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const root = process.argv[2] || join(dirname(fileURLToPath(import.meta.url)), "..", "frontend", "src");

// JS/Vue 全局与模板内置（不含 Vue 自动注入的 $ 系列，另行排除）
const GLOBALS = new Set([
  "String", "Number", "Boolean", "Math", "JSON", "Date", "Array", "Object",
  "parseInt", "parseFloat", "isNaN", "encodeURIComponent", "decodeURIComponent",
  "Infinity", "NaN", "undefined", "null", "true", "false",
  "console", "window", "document", "alert", "confirm", "prompt",
]);

// JS 关键字：内联箭头函数体中的 if/for 等不是未定义符号调用（AUD-P1-04 补强）
const JS_KEYWORDS = new Set([
  "if", "else", "for", "while", "do", "switch", "case", "default", "return",
  "try", "catch", "finally", "throw", "typeof", "new", "delete", "void",
  "in", "of", "await", "yield", "function", "break", "continue",
]);

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) yield* walk(p);
    else if (name.endsWith(".vue")) yield p;
  }
}

let failures = 0;
for (const file of walk(root)) {
  const src = readFileSync(file, "utf8");
  const tplStart = src.indexOf("<template");
  const tplEnd = src.lastIndexOf("</template>");
  if (tplStart < 0 || tplEnd < 0) continue;
  const tpl = src.slice(tplStart, tplEnd);
  const scriptMatch = src.match(/<script[^>]*>[\s\S]*?<\/script>/);
  const script = scriptMatch ? scriptMatch[0] : "";

  // script 内定义：function fn / const fn / let fn / import { fn, fn2 }
  const defined = new Set();
  for (const m of script.matchAll(/\b(?:function|const|let|var)\s+([A-Za-z_$][\w$]*)/g)) defined.add(m[1]);
  for (const m of script.matchAll(/import\s*\{([^}]+)\}/g)) {
    for (const part of m[1].split(",")) {
      const name = part.trim().split(/\s+as\s+/).pop().trim();
      if (name) defined.add(name);
    }
  }

  // v-for 局部变量：(item, idx) in ... / item in ...
  const locals = new Set();
  for (const m of tpl.matchAll(/v-for\s*=\s*"\s*\(?\s*([A-Za-z_$][\w$]*)\s*(?:,\s*([A-Za-z_$][\w$]*)\s*)?(?:,\s*([A-Za-z_$][\w$]*)\s*)?\)?\s+in\s+/g)) {
    for (const g of [m[1], m[2], m[3]]) if (g) locals.add(g);
  }

  // 模板表达式中的函数调用名
  const exprs = [];
  for (const m of tpl.matchAll(/\{\{([\s\S]*?)\}\}/g)) exprs.push(m[1]);
  // AUD-P1-04 防复发：事件绑定（@click/v-on:input）必须纳入表达式提取——
  // 此前 @ 属性从未进入 exprs，事件引用未定义符号永不命中（死代码）。
  for (const m of tpl.matchAll(/\s(?:@|v-on:)[\w.-]+\s*=\s*"([^"]*)"/g)) exprs.push(m[1]);
  for (const m of tpl.matchAll(/\s(?::[\w.-]+|v-if|v-else-if|v-show|v-for|v-model(?:\.\w+)?)\s*=\s*"([^"]*)"/g)) exprs.push(m[1]);

  const missing = new Set();
  for (const expr of exprs) {
    // 剔除字符串字面量与模板字面量（SVG transform="translate(...)" 等非 JS 调用）
    const code = expr.replace(/`[^`]*`/g, "").replace(/'[^']*'/g, "");
    // AUD-P1-04 防复发：整段表达式为单一裸标识符（v-model="x"、:data="y"）必须已定义——
    // 此前仅检查 :attr 形态且要求冒号前缀，v-model 裸标识符漏检。
    const trimmed = code.trim();
    if (/^[A-Za-z_$][\w$]*$/.test(trimmed) && !GLOBALS.has(trimmed) && !trimmed.startsWith("$") &&
        !defined.has(trimmed) && !locals.has(trimmed)) {
      missing.add(trimmed + " (裸标识符引用)");
    }
    // :prop="identifier"（值为单一裸标识符的属性引用，如 :data="levelPie"）
    for (const m of expr.matchAll(/(?:^|\s):[\w.-]+\s*=\s*"([A-Za-z_$][\w$]*)"\s*$/gm)) {
      const name = m[1];
      if (!GLOBALS.has(name) && !name.startsWith("$") && !defined.has(name) && !locals.has(name)) {
        missing.add(name + " (属性引用)");
      }
    }
    for (const m of code.matchAll(/(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(/g)) {
      const name = m[1]; // 负向后行断言排除 obj.method() 方法调用
      if (GLOBALS.has(name) || name.startsWith("$") || JS_KEYWORDS.has(name)) continue;
      if (defined.has(name) || locals.has(name)) continue;
      missing.add(name);
    }
  }
  if (missing.size) {
    failures++;
    console.error(`[FAIL] ${file}\n       模板调用未定义符号: ${[...missing].join(", ")}`);
  }
}
if (failures) {
  console.error(`\n共 ${failures} 个文件存在模板未定义符号 —— 修复后再构建`);
  process.exit(1);
}
console.log("[PASS] 全部 SFC 模板符号均有定义");
