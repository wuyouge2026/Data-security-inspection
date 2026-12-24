// charts.js —— 轻量 SVG 图表组件（零依赖，对齐 Python matplotlib 图表能力）。
import { h } from "vue";

// PieChart 饼图：props { data: [{label, value, color}] , size }
export const PieChart = {
  props: { data: { type: Array, default: () => [] }, size: { type: Number, default: 180 } },
  computed: {
    total() {
      return this.data.reduce((s, d) => s + d.value, 0);
    },
    arcs() {
      const total = this.total;
      if (total <= 0) return [];
      let angle = -Math.PI / 2;
      return this.data.filter((d) => d.value > 0).map((d) => {
        const sweep = (d.value / total) * Math.PI * 2;
        const r = this.size / 2 - 26;
        const x1 = this.size / 2 + r * Math.cos(angle);
        const y1 = this.size / 2 + r * Math.sin(angle);
        angle += sweep;
        const x2 = this.size / 2 + r * Math.cos(angle);
        const y2 = this.size / 2 + r * Math.sin(angle);
        const large = sweep > Math.PI ? 1 : 0;
        return {
          d: `M ${this.size / 2} ${this.size / 2} L ${x1} ${y1} A ${r} ${r} 0 ${large} 1 ${x2} ${y2} Z`,
          color: d.color || "#64748b", label: d.label, value: d.value,
          pct: Math.round((d.value / total) * 100),
        };
      });
    },
  },
  render() {
    return h("svg", { width: this.size, height: this.size, viewBox: `0 0 ${this.size} ${this.size}` }, [
      ...this.arcs.map((a) => h("path", { d: a.d, fill: a.color, stroke: "#fff", "stroke-width": 2, key: a.label })),
      ...this.arcs.map((a, i) =>
        h("text", {
          x: this.size / 2 + 6, y: 14 + i * 13, "text-anchor": "start", "font-size": 11,
          fill: "#334155", key: "t" + i,
        }, `${a.label} ${a.value}（${a.pct}%）`)),
      this.arcs.length === 0
        ? h("text", { x: this.size / 2, y: this.size / 2, "text-anchor": "middle", fill: "#94a3b8", "font-size": 12 }, "暂无数据")
        : h("text", { x: this.size / 2, y: this.size / 2 + 5, "text-anchor": "middle", fill: "#1e3a8a", "font-size": 20, "font-weight": "700" }, String(this.total)),
    ]);
  },
};

// BarChart 柱状图：props { data: [{label, value, color}], height, barWidth }
export const BarChart = {
  props: {
    data: { type: Array, default: () => [] },
    height: { type: Number, default: 160 },
    barWidth: { type: Number, default: 36 },
  },
  computed: {
    max() {
      return Math.max(1, ...this.data.map((d) => d.value));
    },
  },
  render() {
    const n = this.data.length;
    const width = Math.max(240, n * (this.barWidth + 28) + 20);
    const bars = this.data.map((d, i) => {
      const bh = (d.value / this.max) * (this.height - 46);
      const x = 20 + i * (this.barWidth + 28);
      const y = this.height - 22 - bh;
      return [
        h("rect", { x, y, width: this.barWidth, height: Math.max(bh, 1), fill: d.color || "#3b82f6", rx: 3, key: "b" + i }),
        h("text", { x: x + this.barWidth / 2, y: y - 5, "text-anchor": "middle", "font-size": 12, fill: "#0f172a", key: "v" + i }, String(d.value)),
        h("text", { x: x + this.barWidth / 2, y: this.height - 8, "text-anchor": "middle", "font-size": 11, fill: "#64748b", key: "l" + i }, d.label),
      ];
    });
    return h("svg", { width, height: this.height, viewBox: `0 0 ${width} ${this.height}` }, bars);
  },
};

// LineChart 趋势折线图：props { series: [{name, color, data: [{month, value}]}], height }
export const LineChart = {
  props: {
    series: { type: Array, default: () => [] },
    height: { type: Number, default: 200 },
  },
  computed: {
    months() {
      const set = [];
      for (const s of this.series) for (const d of s.data) if (!set.includes(d.month)) set.push(d.month);
      return set.sort();
    },
    max() {
      let m = 1;
      for (const s of this.series) for (const d of s.data) m = Math.max(m, d.value);
      return m;
    },
  },
  render() {
    const W = Math.max(420, 60 + this.months.length * 70);
    const H = this.height;
    const plotW = W - 70, plotH = H - 40;
    const xOf = (mi) => 50 + (mi * plotW) / Math.max(this.months.length - 1, 1);
    const yOf = (v) => H - 24 - (v / this.max) * (plotH - 10);
    const elems = [];
    // 网格线
    for (let g = 0; g <= 4; g++) {
      const y = H - 24 - (g / 4) * (plotH - 10);
      elems.push(h("line", { x1: 45, y1: y, x2: W - 10, y2: y, stroke: "#E0E0E1", "stroke-width": 0.6, key: "g" + g }));
      elems.push(h("text", { x: 42, y: y + 3, "text-anchor": "end", "font-size": 9, fill: "#ADADAD", key: "gv" + g }, String(Math.round((g / 4) * this.max))));
    }
    // 各系列折线 + 点 + 图例
    this.series.forEach((s, si) => {
      const pts = this.months.map((m, mi) => {
        const d = s.data.find((x) => x.month === m);
        return [xOf(mi), d ? yOf(d.value) : null];
      }).filter((p) => p[1] !== null);
      if (pts.length > 0) {
        elems.push(h("polyline", {
          points: pts.map((p) => p.join(",")).join(" "),
          fill: "none", stroke: s.color || "#0032B4", "stroke-width": 2, key: "l" + si,
        }));
        pts.forEach((p, pi) => elems.push(h("circle", { cx: p[0], cy: p[1], r: 3, fill: s.color || "#0032B4", key: "p" + si + pi })));
      }
      elems.push(h("rect", { x: 50 + si * 130, y: 4, width: 10, height: 10, fill: s.color || "#0032B4", key: "lg" + si }));
      elems.push(h("text", { x: 64 + si * 130, y: 13, "font-size": 10, fill: "#4E4E4E", key: "lgt" + si }, s.name));
    });
    // X 轴月份标签
    this.months.forEach((m, mi) => {
      if (this.months.length <= 8 || mi % Math.ceil(this.months.length / 8) === 0) {
        elems.push(h("text", { x: xOf(mi), y: H - 8, "text-anchor": "middle", "font-size": 9, fill: "#ADADAD", key: "m" + mi }, m.slice(2)));
      }
    });
    return h("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}` }, elems);
  },
};
