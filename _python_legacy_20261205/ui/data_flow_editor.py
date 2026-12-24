# -*- coding: utf-8 -*-
"""
数据流图手工编辑画布（GB/T 45577-2025 7.4）

提供：
- DataFlowEditorDialog：QGraphicsView 手工编辑器
    · 节点拖拽移动、双击改名、三类节点（数据来源/业务·系统/数据去向）
    · 连线模式：依次点击两个节点创建有向边
    · Delete 删除选中节点/连线；增删节点
    · 从数据流向清单自动生成初始布局 / 恢复默认布局
    · 保存布局（data_flow_diagrams 表，项目唯一 UPSERT）/ 导出 PNG
- render_diagram_png(nodes, edges, title)：按持久化布局离屏渲染 PNG（供报告取图）

坐标体系：画布像素 W=1000, H=620（与 ChartUtil.build_default_diagram_data 一致）。
"""

from io import BytesIO

from PyQt6.QtCore import Qt, QRectF, QPointF
from PyQt6.QtGui import (
    QFont, QPen, QBrush, QColor, QPainter, QPainterPath, QImage, QCursor
)
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QGraphicsScene, QGraphicsView, QGraphicsObject, QGraphicsPathItem,
    QGraphicsSimpleTextItem, QInputDialog, QMessageBox, QFileDialog, QSizePolicy
)

from . import ui_styles as styles
from utils import ChartUtil

# 画布与节点尺寸
SCENE_W, SCENE_H = 1000, 620
NODE_W, NODE_H = 190, 54

# 节点三类样式（与设计系统/自动布局同源色值）
NODE_STYLES = {
    0: ('#D9E2F7', '#0032B4', '数据来源'),
    1: ('#E6F1FB', '#1F85DF', '业务 / 系统'),
    2: ('#D1FAE5', '#059669', '数据去向'),
}

MODE_SELECT = 'select'
MODE_CONNECT = 'connect'


class FlowNodeItem(QGraphicsObject):
    """可拖拽数据流节点（圆角矩形 + 文字）"""

    def __init__(self, node_id, col, label, parent=None):
        super().__init__(parent)
        self.node_id = node_id
        self.col = col
        self._label = label
        self.setFlags(
            QGraphicsObject.GraphicsItemFlag.ItemIsMovable
            | QGraphicsObject.GraphicsItemFlag.ItemIsSelectable
            | QGraphicsObject.GraphicsItemFlag.ItemSendsGeometryChanges
        )
        self.setAcceptHoverEvents(True)
        self.setCursor(Qt.CursorShape.SizeAllCursor)
        self.setToolTip(f'{label}（双击重命名，拖拽移动）')
        self._edges = []

    # ---- 属性 ----
    def label(self):
        return self._label

    def set_label(self, label):
        self._label = label
        self.setToolTip(f'{label}（双击重命名，拖拽移动）')
        self.update()

    def register_edge(self, edge):
        self._edges.append(edge)

    def unregister_edge(self, edge):
        if edge in self._edges:
            self._edges.remove(edge)

    def center(self) -> QPointF:
        return self.pos() + QPointF(NODE_W / 2, NODE_H / 2)

    def boundary_point(self, toward: QPointF) -> QPointF:
        """中心连线方向上的节点框边界点"""
        c = self.center()
        dx, dy = toward.x() - c.x(), toward.y() - c.y()
        if abs(dx) >= abs(dy):
            return QPointF(c.x() + (NODE_W / 2 if dx >= 0 else -NODE_W / 2), c.y())
        return QPointF(c.x(), c.y() + (NODE_H / 2 if dy >= 0 else -NODE_H / 2))

    # ---- Qt 绘制 ----
    def boundingRect(self):
        return QRectF(-2, -2, NODE_W + 4, NODE_H + 4)

    def paint(self, painter, option, widget=None):
        face, edge, _ = NODE_STYLES.get(self.col, NODE_STYLES[0])
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self.isSelected():
            painter.setPen(QPen(QColor(styles.COLORS['warning']), 2.2))
        else:
            painter.setPen(QPen(QColor(edge), 1.6))
        painter.setBrush(QBrush(QColor(face)))
        painter.drawRoundedRect(QRectF(0, 0, NODE_W, NODE_H), 10, 10)

        painter.setPen(QPen(QColor(styles.COLORS['text_primary'])))
        font = QFont('Microsoft YaHei', 9)
        painter.setFont(font)
        text = self._label if len(self._label) <= 13 else self._label[:12] + '…'
        painter.drawText(QRectF(4, 0, NODE_W - 8, NODE_H),
                         Qt.AlignmentFlag.AlignCenter, text)

    def itemChange(self, change, value):
        if change == QGraphicsObject.GraphicsItemChange.ItemPositionHasChanged:
            # 限制拖拽范围在画布内，并刷新关联连线
            x = max(0, min(SCENE_W - NODE_W, self.pos().x()))
            y = max(0, min(SCENE_H - NODE_H, self.pos().y()))
            self.setPos(x, y)
            for edge in self._edges:
                edge.update_path()
        return super().itemChange(change, value)

    def mouseDoubleClickEvent(self, event):
        text, ok = QInputDialog.getText(
            self.scene().views()[0], '重命名节点', '节点名称：', text=self._label
        )
        if ok and text.strip():
            self.set_label(text.strip())
        super().mouseDoubleClickEvent(event)


class FlowEdgeItem(QGraphicsPathItem):
    """有向连线（带箭头与可选标注），跟随两端节点自动更新"""

    def __init__(self, edge_id, source: FlowNodeItem, target: FlowNodeItem, label=''):
        super().__init__()
        self.edge_id = edge_id
        self.source = source
        self.target = target
        self._label_text = label or ''
        self.setFlags(QGraphicsPathItem.GraphicsItemFlag.ItemIsSelectable)
        self.setZValue(1)
        self._label_item = QGraphicsSimpleTextItem(self._label_text, self)
        self._label_item.setBrush(QBrush(QColor(styles.COLORS['text_secondary'])))
        self._label_item.setFont(QFont('Microsoft YaHei', 8))
        source.register_edge(self)
        target.register_edge(self)
        self.setPen(QPen(QColor(styles.COLORS['text_muted']), 1.4))
        self.update_path()

    def label(self):
        return self._label_text

    def set_label(self, label):
        self._label_text = label or ''
        self._label_item.setText(self._label_text)
        self.update_path()

    def update_path(self):
        if self.source.scene() is None or self.target.scene() is None:
            return
        a = self.source.center()
        b = self.target.center()
        start = self.source.boundary_point(b)
        end = self.target.boundary_point(a)

        path = QPainterPath(start)
        path.lineTo(end)
        # 箭头三角
        dx, dy = end.x() - start.x(), end.y() - start.y()
        length = max(0.0001, (dx * dx + dy * dy) ** 0.5)
        ux, uy = dx / length, dy / length
        size = 11
        left = QPointF(end.x() - ux * size - uy * size * 0.45,
                       end.y() - uy * size + ux * size * 0.45)
        right = QPointF(end.x() - ux * size + uy * size * 0.45,
                        end.y() - uy * size - ux * size * 0.45)
        path.moveTo(end)
        path.lineTo(left)
        path.lineTo(right)
        path.lineTo(end)
        self.setPath(path)

        self._label_item.setPos(
            (start.x() + end.x()) / 2 - self._label_item.boundingRect().width() / 2,
            (start.y() + end.y()) / 2 - 16,
        )

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self.isSelected():
            painter.setPen(QPen(QColor(styles.COLORS['warning']), 2.2))
        else:
            painter.setPen(self.pen())
        painter.drawPath(self.path())


def _arrow_points(path):
    """从 path 提取箭头三角（最后 3 个点）"""
    poly = list(path.toSubpathPolygons())
    if not poly:
        return []
    last = poly[-1]
    return last[-3:]


class DataFlowScene(QGraphicsScene):
    """数据流图场景：网格背景 + 节点/连线管理"""

    def __init__(self, parent=None):
        super().__init__(0, 0, SCENE_W, SCENE_H, parent)
        self.setBackgroundBrush(QBrush(QColor(styles.COLORS['white'])))

    def drawBackground(self, painter, rect):
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
        painter.fillRect(rect, QColor(styles.COLORS['white']))
        painter.setPen(QPen(QColor(styles.COLORS['border']), 0.6))
        step = 40
        x = 0
        while x <= SCENE_W:
            painter.drawLine(QPointF(x, 0), QPointF(x, SCENE_H))
            x += step
        y = 0
        while y <= SCENE_H:
            painter.drawLine(QPointF(0, y), QPointF(SCENE_W, y))
            y += step
        # 画布外框
        painter.setPen(QPen(QColor(styles.COLORS['border_strong']), 1.2))
        painter.drawRect(QRectF(0, 0, SCENE_W, SCENE_H))

    def nodes(self):
        return [i for i in self.items() if isinstance(i, FlowNodeItem)]

    def edges(self):
        return [i for i in self.items() if isinstance(i, FlowEdgeItem)]

    def update_edges_for(self, node):
        for edge in node._edges:
            edge.update_path()

    def add_flow_edge(self, edge_id, source: FlowNodeItem, target: FlowNodeItem, label=''):
        if source is target:
            return None
        # 去重：同向已有边不重复创建
        for e in self.edges():
            if e.source is source and e.target is target:
                return None
        edge = FlowEdgeItem(edge_id, source, target, label)
        self.addItem(edge)
        edge.update_path()
        return edge

    def remove_node(self, node: FlowNodeItem):
        for edge in list(node._edges):
            self.remove_edge(edge)
        self.removeItem(node)

    def remove_edge(self, edge: FlowEdgeItem):
        edge.source.unregister_edge(edge)
        edge.target.unregister_edge(edge)
        self.removeItem(edge)

    def collect_data(self):
        nodes = [
            {'id': n.node_id, 'col': n.col, 'label': n.label(),
             'x': int(n.pos().x()), 'y': int(n.pos().y())}
            for n in self.nodes()
        ]
        edges = [
            {'id': e.edge_id, 'source': e.source.node_id,
             'target': e.target.node_id, 'label': e.label()}
            for e in self.edges()
        ]
        return nodes, edges

    def load_data(self, nodes, edges):
        """按持久化数据重建画布"""
        self.clear()
        node_map = {}
        for n in nodes:
            item = FlowNodeItem(n['id'], int(n.get('col', 0)),
                                n.get('label', ''), None)
            item.setPos(float(n.get('x', 100)), float(n.get('y', 100)))
            self.addItem(item)
            node_map[n['id']] = item
        for idx, e in enumerate(edges):
            s = node_map.get(e.get('source'))
            t = node_map.get(e.get('target'))
            if s and t:
                self.add_flow_edge(e.get('id') or f'e{idx + 1}', s, t,
                                   e.get('label', ''))


class DataFlowView(QGraphicsView):
    """编辑视图：选择/连线两种模式，Delete 删除选中"""

    def __init__(self, scene: DataFlowScene, editor, parent=None):
        super().__init__(scene, parent)
        self.editor = editor
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.NoDrag)
        self.setSceneRect(0, 0, SCENE_W, SCENE_H)

    def set_mode(self, mode):
        self.editor.mode = mode
        if mode == MODE_CONNECT:
            self.setCursor(Qt.CursorShape.CrossCursor)
        else:
            self.setCursor(Qt.CursorShape.ArrowCursor)

    def mousePressEvent(self, event):
        if self.editor.mode == MODE_CONNECT and event.button() == Qt.MouseButton.LeftButton:
            item = self.itemAt(event.pos())
            node = item
            while node is not None and not isinstance(node, FlowNodeItem):
                node = node.parentItem()
            if isinstance(node, FlowNodeItem):
                self.editor.handle_connect_click(node)
                return
            # 点击空白取消 pending
            self.editor.cancel_pending()
            return
        super().mousePressEvent(event)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Delete:
            self.editor.delete_selected()
            return
        if event.key() == Qt.Key.Key_Escape:
            self.editor.cancel_pending()
            return
        super().keyPressEvent(event)


class DataFlowEditorDialog(QDialog):
    """数据流图手工编辑对话框"""

    def __init__(self, db, project_id, project_name='', parent=None):
        super().__init__(parent)
        self.db = db
        self.project_id = project_id
        self.project_name = project_name
        self.mode = MODE_SELECT
        self._pending_source = None
        self._pending_highlight = None
        self._node_seq = 0
        self._edge_seq = 0
        self._dirty = False

        self.setWindowTitle(f'数据流图编辑 - {project_name or f"项目 {project_id}"}')
        self.resize(1120, 760)
        self._init_ui()
        self._load_initial()

    # ---------- UI ----------
    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(8)

        tip = QLabel(
            '拖拽移动节点；双击节点重命名；切换到"连线模式"后依次点击两个节点创建有向边；'
            '选中节点/连线后按 Delete 删除。保存后报告将使用手工布局导出。'
        )
        tip.setStyleSheet(
            f"color: {styles.COLORS['text_secondary']}; font-size: 12px;"
        )
        tip.setWordWrap(True)
        layout.addWidget(tip)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)

        self.select_mode_btn = QPushButton('选择模式')
        self.select_mode_btn.setCheckable(True)
        self.select_mode_btn.setChecked(True)
        self.select_mode_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.select_mode_btn.clicked.connect(lambda: self._switch_mode(MODE_SELECT))
        toolbar.addWidget(self.select_mode_btn)

        self.connect_mode_btn = QPushButton('连线模式')
        self.connect_mode_btn.setCheckable(True)
        self.connect_mode_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        self.connect_mode_btn.clicked.connect(lambda: self._switch_mode(MODE_CONNECT))
        toolbar.addWidget(self.connect_mode_btn)

        toolbar.addSpacing(6)
        toolbar.addWidget(QLabel('节点类型:'))
        self.node_type_combo = QComboBox()
        for col in (0, 1, 2):
            self.node_type_combo.addItem(NODE_STYLES[col][2], col)
        self.node_type_combo.setStyleSheet(styles.COMBO_STYLE)
        toolbar.addWidget(self.node_type_combo)

        add_btn = QPushButton('添加节点')
        add_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        add_btn.clicked.connect(self._add_node)
        toolbar.addWidget(add_btn)

        del_btn = QPushButton('删除选中')
        del_btn.setStyleSheet(styles.BUTTON_DANGER_STYLE)
        del_btn.clicked.connect(self.delete_selected)
        toolbar.addWidget(del_btn)

        toolbar.addStretch()

        regen_btn = QPushButton('从流向清单重新生成')
        regen_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        regen_btn.clicked.connect(self._regenerate_from_flow)
        toolbar.addWidget(regen_btn)

        export_btn = QPushButton('导出 PNG')
        export_btn.setStyleSheet(styles.BUTTON_SECONDARY_STYLE)
        export_btn.clicked.connect(self._export_png)
        toolbar.addWidget(export_btn)

        save_btn = QPushButton('保存布局')
        save_btn.setStyleSheet(styles.BUTTON_PRIMARY_STYLE)
        save_btn.clicked.connect(self._save_layout)
        toolbar.addWidget(save_btn)

        layout.addLayout(toolbar)

        self.status_label = QLabel('')
        self.status_label.setStyleSheet(
            f"color: {styles.COLORS['text_muted']}; font-size: 11px;"
        )
        layout.addWidget(self.status_label)

        self.scene = DataFlowScene(self)
        self.view = DataFlowView(self.scene, self)
        self.view.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout.addWidget(self.view, 1)

    # ---------- 数据加载 ----------
    def _load_initial(self):
        saved = None
        try:
            saved = self.db.get_data_flow_diagram(self.project_id)
        except Exception:
            saved = None
        if saved and saved.get('nodes'):
            self.scene.load_data(saved['nodes'], saved['edges'])
            self._sync_seqs()
            self.status_label.setText(
                '已加载手工布局（保存于 '
                f"{(saved.get('updated_at') or '')[:19]}）"
            )
        else:
            self._regenerate_from_flow(confirm=False)

    def _sync_seqs(self):
        for n in self.scene.nodes():
            try:
                num = int(str(n.node_id).lstrip('n'))
            except ValueError:
                num = 0
            self._node_seq = max(self._node_seq, num)
        for e in self.scene.edges():
            try:
                num = int(str(e.edge_id).lstrip('e'))
            except ValueError:
                num = 0
            self._edge_seq = max(self._edge_seq, num)

    def _regenerate_from_flow(self, confirm=True):
        if confirm:
            reply = QMessageBox.question(
                self, '重新生成',
                '将按数据流向清单重新生成布局并覆盖当前画布，是否继续？',
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        try:
            flows = self.db.get_data_asset_flow(self.project_id)
        except Exception:
            flows = []
        nodes, edges = ChartUtil.build_default_diagram_data(flows)
        self.scene.load_data(nodes, edges)
        self._sync_seqs()
        self._dirty = True
        self.status_label.setText('已按数据流向清单重新生成布局（尚未保存）')

    # ---------- 编辑动作 ----------
    def _switch_mode(self, mode):
        self.mode = mode
        self.select_mode_btn.setChecked(mode == MODE_SELECT)
        self.connect_mode_btn.setChecked(mode == MODE_CONNECT)
        self.view.set_mode(mode)
        if mode == MODE_SELECT:
            self.cancel_pending()

    def _add_node(self):
        col = self.node_type_combo.currentData()
        if col is None:
            col = 0
        self._node_seq += 1
        node_id = f'n{self._node_seq}'
        default_label = NODE_STYLES[int(col)][2]
        node = FlowNodeItem(node_id, int(col), default_label, None)
        # 放置在画布中心附近（轻微错位避免完全重叠）
        import random
        x = SCENE_W / 2 - NODE_W / 2 + random.randint(-60, 60)
        y = SCENE_H / 2 - NODE_H / 2 + random.randint(-40, 40)
        node.setPos(x, y)
        self.scene.addItem(node)
        self._dirty = True
        self.status_label.setText(f'已添加节点 {node_id}（{default_label}），双击可重命名')

    def handle_connect_click(self, node: FlowNodeItem):
        if self._pending_source is None:
            self._pending_source = node
            node.setOpacity(0.75)
            self.status_label.setText(
                f'连线：起点 = {node.label()}，请点击目标节点（Esc 取消）'
            )
            return
        source = self._pending_source
        if source is node:
            self.cancel_pending()
            return
        self._edge_seq += 1
        edge = self.scene.add_flow_edge(
            f'e{self._edge_seq}', source, node
        )
        self.cancel_pending()
        if edge:
            self._dirty = True
            self.status_label.setText(
                f'已创建连线 {edge.source.label()} → {edge.target.label()}'
                '（选中后可 Delete 删除）'
            )
        else:
            self.status_label.setText('未创建连线：已存在同向连线')

    def cancel_pending(self):
        if self._pending_source is not None:
            self._pending_source.setOpacity(1.0)
        self._pending_source = None
        self.status_label.setText('')

    def delete_selected(self):
        selected = list(self.scene.selectedItems())
        if not selected:
            self.status_label.setText('未选中要删除的节点或连线')
            return
        removed_nodes = removed_edges = 0
        for item in selected:
            if isinstance(item, FlowNodeItem):
                self.scene.remove_node(item)
                removed_nodes += 1
            elif isinstance(item, FlowEdgeItem):
                self.scene.remove_edge(item)
                removed_edges += 1
        self._dirty = True
        self.status_label.setText(
            f'已删除 {removed_nodes} 个节点、{removed_edges} 条连线（尚未保存）'
        )

    # ---------- 保存 / 导出 ----------
    def _save_layout(self):
        nodes, edges = self.scene.collect_data()
        try:
            self.db.save_data_flow_diagram(
                self.project_id, nodes, edges,
                title=f'数据流图 - {self.project_name}'
            )
            self._dirty = False
            self.status_label.setText(
                f'布局已保存（{len(nodes)} 节点 / {len(edges)} 连线）——'
                '报告生成时将优先使用手工布局'
            )
        except Exception as e:
            QMessageBox.critical(self, '错误', f'保存布局失败：{str(e)}')

    def _export_png(self):
        buf = render_diagram_png(*self.scene.collect_data(),
                                 title=f'数据流图 - {self.project_name}')
        default_name = f"数据流图_{self.project_name or self.project_id}.png"
        file_path, _ = QFileDialog.getSaveFileName(
            self, '导出数据流图', default_name, 'PNG 图片 (*.png);;所有文件 (*.*)'
        )
        if not file_path:
            return
        if not file_path.lower().endswith('.png'):
            file_path += '.png'
        with open(file_path, 'wb') as f:
            f.write(buf.getvalue())
        self.status_label.setText(f'数据流图已导出：{file_path}')
        QMessageBox.information(self, '成功', f'数据流图已导出：\n{file_path}')

    def closeEvent(self, event):
        if self._dirty:
            reply = QMessageBox.question(
                self, '未保存的更改',
                '画布有未保存的布局更改，退出将丢失。是否仍要退出？',
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        event.accept()


def render_diagram_png(nodes, edges, title='数据流图') -> BytesIO:
    """按节点/连线数据离屏渲染数据流图 PNG（供报告取图，无需打开编辑器）"""
    scene = DataFlowScene()
    scene.load_data(nodes, edges)

    img = QImage(int(SCENE_W * 2), int(SCENE_H * 2),
                 QImage.Format.Format_ARGB32)
    img.fill(QColor(styles.COLORS['white']))
    painter = QPainter(img)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(2, 2)
    scene.render(painter, QRectF(0, 0, SCENE_W, SCENE_H))
    painter.end()

    from PyQt6.QtCore import QBuffer
    qbuffer = QBuffer()
    qbuffer.open(QBuffer.OpenModeFlag.WriteOnly)
    img.save(qbuffer, 'PNG')
    buf = BytesIO(bytes(qbuffer.data()))
    qbuffer.close()
    return buf
