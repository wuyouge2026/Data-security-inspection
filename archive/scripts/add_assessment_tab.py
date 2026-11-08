# 代码追加脚本
with open('ui/interview_widget.py', 'a', encoding='utf-8') as f:
    f.write('''
    def _add_interview_assessment_tab(self):
        """添加访谈评估选项卡"""
        tab = QWidget()
        layout = QVBoxLayout()

        # 项目选择
        project_layout = QHBoxLayout()
        project_layout.addWidget(QLabel("选择项目:"))
        self.project_combo = QComboBox()
        self.project_combo.currentIndexChanged.connect(self._on_project_changed)
        project_layout.addWidget(self.project_combo)
        project_layout.addStretch()
        layout.addLayout(project_layout)

        # 评估大项选择
        category_layout = QHBoxLayout()
        category_layout.addWidget(QLabel("评估大项:"))
        self.major_category_combo = QComboBox()
        self.major_category_combo.currentIndexChanged.connect(self._on_category_changed)
        category_layout.addWidget(self.major_category_combo)
        category_layout.addStretch()
        layout.addLayout(category_layout)

        # 保存按钮
        button_layout = QHBoxLayout()
        save_btn = QPushButton("保存所有评估结果")
        save_btn.clicked.connect(self._save_all_results)
        button_layout.addWidget(save_btn)
        button_layout.addStretch()
        layout.addLayout(button_layout)

        # 访谈项滚动区域
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)

        # 访谈项容器
        from ui.interview_item_widget import InterviewItemWidget
        self.assessment_container = QWidget()
        self.assessment_layout = QVBoxLayout()
        self.assessment_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.assessment_container.setLayout(self.assessment_layout)

        scroll.setWidget(self.assessment_container)
        layout.addWidget(scroll)

        tab.setLayout(layout)
        self.tab_widget.addTab(tab, "访谈评估")

        # 加载项目列表
        self._load_projects()

        # 加载评估大项
        self._load_major_categories()

        # 存储访谈项组件
        self.assessment_items = {}

    def _load_projects(self):
        """加载项目列表"""
        try:
            conn = self.db._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT id, name, organization FROM projects WHERE status != 'deleted'")
            projects = cursor.fetchall()
            conn.close()

            self.project_combo.clear()
            self.project_combo.addItem("-- 请选择项目 --", None)
            for project in projects:
                self.project_combo.addItem(
                    f"{project['name']} ({project['organization'] or '未填写'})",
                    project['id']
                )

        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载项目列表失败: {e}")

    def _load_major_categories(self):
        """加载评估大项列表"""
        try:
            items = self.db.get_interview_items()
            categories = sorted(set(item['major_category'] for item in items if item['major_category']))

            self.major_category_combo.clear()
            self.major_category_combo.addItem("-- 全部大项 --", None)
            for category in categories:
                self.major_category_combo.addItem(category, category)

        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载评估大项失败: {e}")

    def _on_project_changed(self, index: int):
        """项目改变"""
        project_id = self.project_combo.currentData()
        self.current_project_id = project_id

        # 清空访谈项
        self._clear_assessment_items()

        # 加载访谈项
        if project_id:
            self._load_assessment_items()

    def _on_category_changed(self, index: int):
        """评估大项改变"""
        self._clear_assessment_items()

        if self.current_project_id:
            self._load_assessment_items()

    def _clear_assessment_items(self):
        """清空访谈项"""
        # 删除所有访谈项组件
        for item_id, widget in self.assessment_items.items():
            widget.deleteLater()

        self.assessment_items.clear()

    def _load_assessment_items(self):
        """加载访谈项"""
        major_category = self.major_category_combo.currentData()

        try:
            # 获取访谈项
            items = self.db.get_interview_items(major_category=major_category)

            # 获取已有的评估结果
            results = {}
            if self.current_project_id:
                results_list = self.db.get_interview_results(self.current_project_id, major_category)
                for result in results_list:
                    results[result['item_id']] = result

            # 创建访谈项组件
            from ui.interview_item_widget import InterviewItemWidget

            for item in items:
                item_data = dict(item)
                result_data = results.get(item['id'], {})

                widget = InterviewItemWidget(
                    item_data,
                    result_data,
                    self.current_project_id,
                    self.current_user.get('id') if isinstance(self.current_user, dict) else self.current_user.id,
                    self.db
                )

                self.assessment_items[item['id']] = widget
                self.assessment_layout.addWidget(widget)

        except Exception as e:
            QMessageBox.warning(self, "错误", f"加载访谈项失败: {e}")

    def _save_all_results(self):
        """保存所有评估结果"""
        if not self.current_project_id:
            QMessageBox.warning(self, "警告", "请先选择项目！")
            return

        try:
            saved_count = 0
            for item_id, widget in self.assessment_items.items():
                widget._save_result()
                saved_count += 1

            QMessageBox.information(
                self,
                "成功",
                f"成功保存 {saved_count} 条评估结果！"
            )

        except Exception as e:
            QMessageBox.critical(self, "错误", f"保存失败: {e}")
''')
print('代码已追加到文件末尾')
