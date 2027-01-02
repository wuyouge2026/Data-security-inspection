<script setup>
import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";

const name = ref("");
const org = ref("");
const msg = ref("");
const err = ref("");
const members = ref([]);
const mForm = ref({ name: "", department: "", position: "", role: "组长", task_allocation: "" });

// 报告生成
const planMsg = ref("");

watch(() => store.projectId, () => { refreshMembers(); });

async function refreshMembers() {
  if (!store.projectId) return;
  members.value = await api.listMembers(store.projectId);
}




async function generatePlan() {
  planMsg.value = "";
  if (!store.projectId) { planMsg.value = "请先选择项目"; return; }
  try {
    const path = await api.generateAssessmentPlan(store.projectId, "data/reports");
    planMsg.value = `评估方案已生成：${path}`;
  } catch (e) {
    planMsg.value = "生成失败: " + e.message;
  }
}

async function createProject() {
  err.value = msg.value = "";
  if (!name.value || !org.value) { err.value = "项目名称与单位名称为必填项"; return; }
  try {
    const id = await api.createProject(name.value, org.value);
    msg.value = `项目已创建（ID=${id}）`;
    name.value = org.value = "";
    store.projects = await api.listProjects();
    store.projectId = id;
  } catch (e) {
    err.value = e.message;
  }
}

function pickProject(id) {
  store.projectId = Number(id) || null;
  refreshMembers();
}

// ---- 评估主体信息（对齐 Python basic_info_widget 全字段）----
const basic = ref({
  id: 0, name: "", organization: "", organization_code: "", organization_type: "国有企业",
  industry: "", address: "", contact_person: "", contact_phone: "",
  data_security_officer: "", personal_info_officer: "",
  operating_region: "", foreign_capital: false,
  assessment_start_date: "", assessment_end_date: "",
  assessment_scope: "", assessment_type: "自评估",
  involves_important_data: false, involves_core_data: false,
  involves_personal_info: false, data_exit: false,
  is_cii: false,
});

const ORG_TYPES = ["国有企业", "民营企业", "外资企业", "合资企业", "事业单位", "政府机关", "其他"];
const ASSESS_TYPES = ["自评估", "第三方评估", "监管部门检查"];

async function loadBasic() {
  if (!store.projectId) return;
  try {
    const p = await api.getProject(store.projectId);
    if (p) {
      Object.keys(basic.value).forEach((k) => {
        if (p[k] !== undefined && p[k] !== null) basic.value[k] = p[k];
      });
      basic.value.id = p.id;
    }
  } catch (e) {
    err.value = e.message;
  }
}
watch(() => store.projectId, () => loadBasic(), { immediate: true });

async function saveBasic() {
  err.value = msg.value = "";
  if (!basic.value.name || !basic.value.organization) {
    err.value = "项目名称与单位名称为必填项";
    return;
  }
  try {
    await api.updateProjectBasicInfo({ ...basic.value, id: Number(basic.value.id) });
    msg.value = "评估主体信息已保存";
    store.projects = await api.listProjects();
  } catch (e) {
    err.value = e.message;
  }
}

async function addMember() {
  if (!store.projectId) { err.value = "请先选择项目"; return; }
  if (!mForm.value.name) { err.value = "成员姓名必填"; return; }
  try {
    await api.addMember({ ...mForm.value, project_id: store.projectId });
    mForm.value = { name: "", department: "", position: "", role: "组长", task_allocation: "" };
    msg.value = "成员已添加";
    refreshMembers();
  } catch (e) {
    err.value = e.message;
  }
}

async function removeMember(id) {
  await api.removeMember(store.projectId, id);
  refreshMembers();
}

if (store.projectId) { refreshMembers(); }
</script>

<template>
  <div>
    <div class="page-head"><h1>基础信息配置</h1></div>

    <div class="card">
      <h3>评估项目</h3>
      <div class="proj-row" v-for="p in store.projects" :key="p.id"
           :class="{ sel: p.id === store.projectId }" @click="pickProject(p.id)">
        <b>{{ p.name }}</b><span class="dim">{{ p.organization }} · {{ p.status }}</span>
      </div>
      <p v-if="store.projects.length === 0" class="empty">暂无项目，请在下方创建。</p>
      <div class="grid">
        <input v-model="name" placeholder="项目名称（如：XX单位数据安全风险评估-2026）" />
        <input v-model="org" placeholder="被评估单位名称" />
        <button class="primary" @click="createProject">创建项目</button>
      </div>
    </div>

    <div class="card" v-if="store.projectId">
      <h3>评估主体信息（对齐 GB/T 45577 基本信息）</h3>
      <h4>基本信息</h4>
      <div class="grid">
        <label class="chk">单位名称 *</label><input v-model="basic.organization" placeholder="单位名称" />
        <label class="chk">信用代码</label><input v-model="basic.organization_code" placeholder="统一社会信用代码" />
        <label class="chk">单位类型</label>
        <select v-model="basic.organization_type"><option v-for="t in ORG_TYPES" :key="t">{{ t }}</option></select>
        <label class="chk">所属行业</label><input v-model="basic.industry" placeholder="所属行业" />
        <label class="chk">办公地址</label><input v-model="basic.address" placeholder="办公地址" />
      </div>
      <h4>联系人</h4>
      <div class="grid">
        <label class="chk">联系人</label><input v-model="basic.contact_person" />
        <label class="chk">联系电话</label><input v-model="basic.contact_phone" />
      </div>
      <h4>负责人</h4>
      <div class="grid">
        <label class="chk">数据安全负责人</label><input v-model="basic.data_security_officer" />
        <label class="chk">个人信息负责人</label><input v-model="basic.personal_info_officer" />
      </div>
      <h4>补充信息</h4>
      <div class="grid">
        <label class="chk">业务运营地区</label><input v-model="basic.operating_region" />
        <label class="chk">境外上市情况</label>
        <select v-model="basic.foreign_capital">
          <option :value="false">否</option><option :value="true">是</option>
        </select>
      </div>
      <h4>评估周期与范围</h4>
      <div class="grid">
        <label class="chk">开始日期</label><input v-model="basic.assessment_start_date" placeholder="2026-01-01" />
        <label class="chk">结束日期</label><input v-model="basic.assessment_end_date" placeholder="2026-12-31" />
        <label class="chk">评估类型</label>
        <select v-model="basic.assessment_type"><option v-for="t in ASSESS_TYPES" :key="t">{{ t }}</option></select>
      </div>
      <label class="chk">评估范围描述</label>
      <textarea v-model="basic.assessment_scope" rows="2" placeholder="覆盖的数据类型/业务系统/处理活动等"></textarea>
      <div class="row" style="flex-wrap:wrap;gap:16px">
        <label class="chk"><input type="checkbox" v-model="basic.involves_important_data" /> 涉及重要数据</label>
                        <label class="chk"><input type="checkbox" v-model="basic.involves_core_data" /> 涉及核心数据</label>
                        <label class="chk"><input type="checkbox" v-model="basic.is_cii" /> 关键信息基础设施</label>
        <label class="chk"><input type="checkbox" v-model="basic.involves_personal_info" /> 涉及个人信息</label>
        <label class="chk"><input type="checkbox" v-model="basic.data_exit" /> 存在数据出境</label>
      </div>
      <div class="row">
        <button class="primary" @click="saveBasic">保存评估主体信息</button>
        <span v-if="msg" class="ok">{{ msg }}</span>
        <span v-if="err" class="err">{{ err }}</span>
      </div>
    </div>

    <div class="card">
      <h3>评估团队（当前项目）</h3>
      <table v-if="members.length">
        <thead><tr><th>姓名</th><th>部门</th><th>职务</th><th>角色</th><th>任务分工</th><th></th></tr></thead>
        <tbody>
          <tr v-for="m in members" :key="m.id">
            <td>{{ m.name }}</td><td>{{ m.department }}</td><td>{{ m.position }}</td>
            <td>{{ m.role }}</td><td>{{ m.task_allocation }}</td>
            <td><a class="danger" @click="removeMember(m.id)">移除</a></td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">暂无成员。</p>
      <div class="grid five">
        <input v-model="mForm.name" placeholder="姓名 *" />
        <input v-model="mForm.department" placeholder="部门" />
        <input v-model="mForm.position" placeholder="职务" />
        <select v-model="mForm.role"><option>组长</option><option>评估员</option><option>技术支持</option></select>
        <input v-model="mForm.task_allocation" placeholder="任务分工" />
        <button class="primary" @click="addMember">添加</button>
      </div>
    </div>

    <div class="card">
      <h3>📄 评估方案生成（GB/T 45577-2025）</h3>
      <div class="row">
        <button class="primary" @click="generatePlan">📋 生成评估方案(Word)</button>
        <span v-if="planMsg" class="ok">{{ planMsg }}</span>
      </div>
      <p class="dim">基于当前项目基础信息与评估安排，生成评估方案文档（Word）。输出至 data/reports/ 目录。评估报告与底稿请前往「报告生成」页（完成调研访谈和风险分析后生成）。</p>
    </div>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
