import os
import sys
from pathlib import Path

from PyQt5.QtCore import QTimer, Qt
from PyQt5.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

from audit import export_audit_csv, get_recent_activity, get_stats, log_action
from config import APP_NAME
from crypto_engine import CryptoError, check_password_strength, decrypt_file, encrypt_file, inspect_package
from database import DatabaseManager
from dlp_engine import DLPEngine
from sharing import ShareError, create_share, mark_share_used, resolve_share, validate_manifest


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.db = DatabaseManager()
        self.dlp_engine = DLPEngine()
        self.actor = 'local_user'
        self.selected_file = ''
        self.selected_decrypt_file = ''
        self.selected_share_file = ''
        self.selected_manifest_file = ''
        self._setup_window()
        self._build_ui()
        self.refresh_all()

    def _setup_window(self):
        self.setWindowTitle(APP_NAME)
        self.resize(1360, 860)
        self.setMinimumSize(1180, 760)

    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        main_layout = QHBoxLayout(root)
        main_layout.setContentsMargins(14, 14, 14, 14)
        main_layout.setSpacing(18)

        sidebar_card = QFrame()
        sidebar_card.setObjectName('sidebarCard')
        sidebar_card.setMinimumWidth(230)
        sidebar_card.setMaximumWidth(280)
        sidebar = QVBoxLayout(sidebar_card)
        sidebar.setContentsMargins(16, 18, 16, 18)
        sidebar.setSpacing(12)

        brand = QLabel('SecureShield')
        brand.setStyleSheet('font-size: 26px; font-weight: 700; color: #38e6e1;')
        subtitle = QLabel('Transfer & DLP')
        subtitle.setStyleSheet('color: #9ca3af; margin-bottom: 14px;')
        sidebar.addWidget(brand)
        sidebar.addWidget(subtitle)

        self.nav_buttons = {}
        for key, label in [
            ('dashboard', 'Dashboard'),
            ('encrypt', 'Encrypt / Decrypt'),
            ('share', 'Secure Sharing'),
            ('policies', 'DLP Policies'),
            ('logs', 'Audit Logs'),
        ]:
            btn = QPushButton(label)
            btn.setMinimumHeight(46)
            btn.clicked.connect(lambda _, k=key: self.show_page(k))
            sidebar.addWidget(btn)
            self.nav_buttons[key] = btn
        sidebar.addStretch()

        self.page_stack = QStackedWidget()
        self.page_indices = {}
        self.pages = {}
        for key, builder in [
            ('dashboard', self._build_dashboard_page),
            ('encrypt', self._build_encrypt_page),
            ('share', self._build_share_page),
            ('policies', self._build_policy_page),
            ('logs', self._build_logs_page),
        ]:
            page = builder()
            self.pages[key] = page
            wrapped = self._make_scroll_page(page)
            self.page_indices[key] = self.page_stack.addWidget(wrapped)

        main_layout.addWidget(sidebar_card, 0)
        main_layout.addWidget(self.page_stack, 1)

        self.show_page('dashboard')
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_dashboard)
        self.timer.start(3000)

    def _make_scroll_page(self, content: QWidget) -> QScrollArea:
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        area.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(content)
        layout.addStretch()
        area.setWidget(container)
        return area

    def _wrap_card(self, title_text: str, value_label: QLabel) -> QFrame:
        frame = QFrame()
        frame.setObjectName('metricCard')
        frame.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)
        title = QLabel(title_text)
        title.setStyleSheet('color: #9ca3af; font-size: 14px;')
        value_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        value_label.setStyleSheet('font-size: 26px; font-weight: 700; color: #e5e7eb;')
        layout.addWidget(title)
        layout.addWidget(value_label)
        return frame

    def _section_title(self, text: str) -> QLabel:
        title = QLabel(text)
        title.setStyleSheet('font-size: 20px; font-weight: 700; margin-top: 8px;')
        return title

    def _set_grid_defaults(self, grid: QGridLayout):
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        grid.setColumnStretch(0, 0)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(2, 0)

    def _line(self, placeholder: str = '', read_only: bool = False) -> QLineEdit:
        widget = QLineEdit()
        widget.setPlaceholderText(placeholder)
        widget.setReadOnly(read_only)
        widget.setMinimumHeight(40)
        return widget

    def _button(self, text: str, handler=None, wide: bool = False) -> QPushButton:
        btn = QPushButton(text)
        btn.setMinimumHeight(42)
        if wide:
            btn.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        if handler:
            btn.clicked.connect(handler)
        return btn

    def _build_dashboard_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(16)

        title = QLabel('Security Dashboard')
        title.setStyleSheet('font-size: 28px; font-weight: 700;')
        layout.addWidget(title)

        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.encrypt_count = QLabel('0')
        self.decrypt_count = QLabel('0')
        self.dlp_count = QLabel('0')
        self.share_count = QLabel('0')
        cards.addWidget(self._wrap_card('Encrypted Files', self.encrypt_count))
        cards.addWidget(self._wrap_card('Decrypt / Access', self.decrypt_count))
        cards.addWidget(self._wrap_card('DLP Blocks', self.dlp_count))
        cards.addWidget(self._wrap_card('Shares Created', self.share_count))
        layout.addLayout(cards)

        self.figure = Figure(facecolor='#0b1220')
        self.chart_canvas = FigureCanvas(self.figure)
        self.chart_canvas.setMinimumHeight(300)
        layout.addWidget(self.chart_canvas)

        recent_title = self._section_title('Recent Activity')
        self.recent_box = QTextEdit()
        self.recent_box.setReadOnly(True)
        self.recent_box.setMinimumHeight(240)
        layout.addWidget(recent_title)
        layout.addWidget(self.recent_box)
        return page

    def _build_encrypt_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(16)

        title = QLabel('Encrypt / Decrypt')
        title.setStyleSheet('font-size: 28px; font-weight: 700;')
        layout.addWidget(title)

        grid = QGridLayout()
        self._set_grid_defaults(grid)
        self.file_label = self._line(read_only=True)
        browse_btn = self._button('Browse File', self.select_encrypt_file)
        browse_btn.setMinimumWidth(150)
        grid.addWidget(QLabel('Selected File'), 0, 0)
        grid.addWidget(self.file_label, 0, 1)
        grid.addWidget(browse_btn, 0, 2)

        self.recipient_input = self._line('alice@company.local; user@gmail.com')
        grid.addWidget(QLabel('Recipients'), 1, 0)
        grid.addWidget(self.recipient_input, 1, 1, 1, 2)

        self.password_input = self._line('Enter encryption password')
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_hint = QLabel('')
        self.password_hint.setWordWrap(True)
        self.password_hint.setMinimumWidth(190)
        self.password_input.textChanged.connect(self.update_password_hint)
        grid.addWidget(QLabel('Password'), 2, 0)
        grid.addWidget(self.password_input, 2, 1)
        grid.addWidget(self.password_hint, 2, 2)
        layout.addLayout(grid)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        scan_btn = self._button('Run DLP Scan', self.run_dlp_scan)
        encrypt_btn = self._button('Encrypt File', self.encrypt_action)
        btn_row.addWidget(scan_btn)
        btn_row.addWidget(encrypt_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        layout.addWidget(QLabel('Scan Output'))
        self.scan_output = QTextEdit()
        self.scan_output.setReadOnly(True)
        self.scan_output.setMinimumHeight(220)
        layout.addWidget(self.scan_output)

        self.ai_card = QFrame()
        self.ai_card.setObjectName('aiRiskCard')
        ai_layout = QVBoxLayout(self.ai_card)
        ai_layout.setContentsMargins(14, 14, 14, 14)
        ai_layout.setSpacing(8)
        ai_title = QLabel('AI-Assisted Sensitivity Classification')
        ai_title.setStyleSheet('font-size: 18px; font-weight: 700;')
        self.ai_risk_badge = QLabel('Not analyzed yet')
        self.ai_risk_badge.setAlignment(Qt.AlignCenter)
        self.ai_risk_badge.setMinimumHeight(38)
        self.ai_risk_badge.setStyleSheet('background: #1f2937; border-radius: 10px; font-weight: 700; padding: 6px 12px;')
        self.ai_risk_summary = QLabel('Run a DLP scan to generate a visible Low / Medium / High risk classification.')
        self.ai_risk_summary.setWordWrap(True)
        self.ai_risk_reasons = QTextEdit()
        self.ai_risk_reasons.setReadOnly(True)
        self.ai_risk_reasons.setMinimumHeight(120)
        ai_layout.addWidget(ai_title)
        ai_layout.addWidget(self.ai_risk_badge)
        ai_layout.addWidget(self.ai_risk_summary)
        ai_layout.addWidget(self.ai_risk_reasons)
        layout.addWidget(self.ai_card)

        decrypt_title = self._section_title('Decrypt Package')
        layout.addWidget(decrypt_title)

        dec_grid = QGridLayout()
        self._set_grid_defaults(dec_grid)
        self.decrypt_file_label = self._line(read_only=True)
        dec_browse = self._button('Select Encrypted File', self.select_decrypt_file)
        dec_browse.setMinimumWidth(180)
        dec_grid.addWidget(QLabel('Encrypted File'), 0, 0)
        dec_grid.addWidget(self.decrypt_file_label, 0, 1)
        dec_grid.addWidget(dec_browse, 0, 2)

        self.decrypt_password = self._line('Enter decryption password')
        self.decrypt_password.setEchoMode(QLineEdit.Password)
        dec_grid.addWidget(QLabel('Password'), 1, 0)
        dec_grid.addWidget(self.decrypt_password, 1, 1, 1, 2)
        layout.addLayout(dec_grid)

        dec_btn = self._button('Decrypt File', self.decrypt_action, wide=True)
        layout.addWidget(dec_btn)

        self.decrypt_output = QTextEdit()
        self.decrypt_output.setReadOnly(True)
        self.decrypt_output.setMinimumHeight(180)
        layout.addWidget(self.decrypt_output)
        layout.addStretch()
        return page

    def _build_share_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(16)

        title = QLabel('Secure Sharing')
        title.setStyleSheet('font-size: 28px; font-weight: 700;')
        layout.addWidget(title)

        form = QGridLayout()
        self._set_grid_defaults(form)
        self.share_file_label = self._line(read_only=True)
        share_file_btn = self._button('Select Encrypted File', self.select_share_file)
        share_file_btn.setMinimumWidth(180)
        form.addWidget(QLabel('Encrypted File'), 0, 0)
        form.addWidget(self.share_file_label, 0, 1)
        form.addWidget(share_file_btn, 0, 2)

        self.share_recipient = self._line('recipient@example.com')
        form.addWidget(QLabel('Recipient'), 1, 0)
        form.addWidget(self.share_recipient, 1, 1, 1, 2)

        self.share_expiry = QSpinBox()
        self.share_expiry.setRange(1, 10080)
        self.share_expiry.setValue(60)
        self.share_expiry.setSuffix(' min')
        self.share_expiry.setMinimumHeight(40)
        form.addWidget(QLabel('Expiry'), 2, 0)
        form.addWidget(self.share_expiry, 2, 1)
        layout.addLayout(form)

        share_btn_row = QHBoxLayout()
        share_btn_row.setSpacing(10)
        create_btn = self._button('Create Share Bundle', self.generate_share)
        validate_btn = self._button('Validate Manifest', self.validate_selected_manifest)
        share_btn_row.addWidget(create_btn)
        share_btn_row.addWidget(validate_btn)
        share_btn_row.addStretch()
        layout.addLayout(share_btn_row)

        self.share_output = QTextEdit()
        self.share_output.setReadOnly(True)
        self.share_output.setMinimumHeight(150)
        layout.addWidget(self.share_output)

        access_title = self._section_title('Access Shared Bundle')
        layout.addWidget(access_title)

        access_grid = QGridLayout()
        self._set_grid_defaults(access_grid)
        self.access_manifest_input = self._line(read_only=True)
        manifest_btn = self._button('Browse Manifest', self.select_manifest_file)
        manifest_btn.setMinimumWidth(160)
        access_grid.addWidget(QLabel('Manifest File'), 0, 0)
        access_grid.addWidget(self.access_manifest_input, 0, 1)
        access_grid.addWidget(manifest_btn, 0, 2)

        self.access_token_input = self._line('Optional local token lookup')
        access_grid.addWidget(QLabel('Share Token'), 1, 0)
        access_grid.addWidget(self.access_token_input, 1, 1, 1, 2)

        self.access_password = self._line('Enter decryption password')
        self.access_password.setEchoMode(QLineEdit.Password)
        access_grid.addWidget(QLabel('Password'), 2, 0)
        access_grid.addWidget(self.access_password, 2, 1, 1, 2)
        layout.addLayout(access_grid)

        access_btn = self._button('Access Share', self.access_share, wide=True)
        layout.addWidget(access_btn)

        self.access_output = QTextEdit()
        self.access_output.setReadOnly(True)
        self.access_output.setMinimumHeight(110)
        layout.addWidget(self.access_output)

        self.share_table = QTableWidget(0, 5)
        self.share_table.setHorizontalHeaderLabels(['Token', 'Recipient', 'Expires At', 'Status', 'Manifest'])
        self.share_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.share_table.setMinimumHeight(240)
        self.share_table.cellDoubleClicked.connect(self.load_selected_share_into_form)
        layout.addWidget(QLabel('Local Share Registry'))
        layout.addWidget(self.share_table)
        layout.addStretch()
        return page

    def _build_policy_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(16)

        title = QLabel('DLP Policies')
        title.setStyleSheet('font-size: 28px; font-weight: 700;')
        layout.addWidget(title)

        form = QFormLayout()
        form.setSpacing(12)
        self.policy_name = self._line()
        self.policy_type = QComboBox()
        self.policy_type.addItems(['file_type', 'keyword', 'pattern'])
        self.policy_type.setMinimumHeight(40)
        self.policy_pattern = self._line()
        self.policy_action = QComboBox()
        self.policy_action.addItems(['block_external', 'warn_external', 'block_any', 'warn_any'])
        self.policy_action.setMinimumHeight(40)
        self.policy_desc = self._line()
        self.policy_enabled = QCheckBox('Enabled')
        self.policy_enabled.setChecked(True)
        form.addRow('Name', self.policy_name)
        form.addRow('Type', self.policy_type)
        form.addRow('Pattern', self.policy_pattern)
        form.addRow('Action', self.policy_action)
        form.addRow('Description', self.policy_desc)
        form.addRow('', self.policy_enabled)
        layout.addLayout(form)

        policy_btns = QHBoxLayout()
        policy_btns.setSpacing(10)
        add_btn = self._button('Add Policy', self.add_policy)
        toggle_btn = self._button('Toggle Selected', self.toggle_policy)
        delete_btn = self._button('Delete Selected', self.delete_policy)
        policy_btns.addWidget(add_btn)
        policy_btns.addWidget(toggle_btn)
        policy_btns.addWidget(delete_btn)
        policy_btns.addStretch()
        layout.addLayout(policy_btns)

        self.policy_table = QTableWidget(0, 6)
        self.policy_table.setHorizontalHeaderLabels(['ID', 'Name', 'Type', 'Pattern', 'Action', 'Enabled'])
        self.policy_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.policy_table.setMinimumHeight(420)
        layout.addWidget(self.policy_table)
        layout.addStretch()
        return page

    def _build_logs_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(16)

        title = QLabel('Audit Logs')
        title.setStyleSheet('font-size: 28px; font-weight: 700;')
        layout.addWidget(title)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        refresh_btn = self._button('Refresh Logs', self.refresh_logs_table)
        export_btn = self._button('Export CSV', self.export_logs)
        btn_row.addWidget(refresh_btn)
        btn_row.addWidget(export_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.logs_table = QTableWidget(0, 7)
        self.logs_table.setHorizontalHeaderLabels(['Time', 'Actor', 'Action', 'File', 'Recipient', 'Result', 'Details'])
        self.logs_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.logs_table.setMinimumHeight(560)
        layout.addWidget(self.logs_table)
        layout.addStretch()
        return page

    def show_page(self, key: str):
        self.page_stack.setCurrentIndex(self.page_indices[key])
        for name, btn in self.nav_buttons.items():
            if name == key:
                btn.setStyleSheet('background-color: #38e6e1; color: #0b1220; font-weight: 700;')
            else:
                btn.setStyleSheet('')
        if key == 'logs':
            self.refresh_logs_table()
        elif key == 'policies':
            self.refresh_policies_table()
        elif key == 'share':
            self.refresh_shares_table()
        elif key == 'dashboard':
            self.refresh_dashboard()

    def _friendly_error(self, exc: Exception) -> str:
        message = str(exc).strip() or exc.__class__.__name__
        if isinstance(exc, OSError) and getattr(exc, 'errno', None) == 28:
            return 'No free disk space is available in the selected save location. Free some space, then try again.'
        if 'No space left on device' in message:
            return 'No free disk space is available in the selected save location. Free some space, then try again.'
        return message

    def update_password_hint(self):
        valid, message = check_password_strength(self.password_input.text())
        self.password_hint.setText(message)
        self.password_hint.setStyleSheet('color: #4ade80;' if valid else 'color: #f87171;')

    def _render_ai_assessment(self, assessment: dict):
        if not assessment:
            self.ai_risk_badge.setText('Not analyzed yet')
            self.ai_risk_badge.setStyleSheet('background: #1f2937; border-radius: 10px; font-weight: 700; padding: 6px 12px;')
            self.ai_risk_summary.setText('Run a DLP scan to generate a visible Low / Medium / High risk classification.')
            self.ai_risk_reasons.setText('')
            return

        level = assessment.get('level', 'Unknown')
        score = assessment.get('score', 0)
        color = assessment.get('color', '#1f2937')
        recommendation = assessment.get('recommendation', '')
        self.ai_risk_badge.setText(f'AI Risk Level: {level}  |  Score: {score}')
        self.ai_risk_badge.setStyleSheet(f'background: {color}; color: #0b1220; border-radius: 10px; font-weight: 700; padding: 6px 12px;')
        self.ai_risk_summary.setText(
            f"Model: {assessment.get('model', 'N/A')}\nRecommendation: {recommendation}"
        )
        reasons = assessment.get('reasons', [])
        signals = assessment.get('signals', [])
        lines = ['Key reasons:']
        for reason in reasons:
            lines.append(f'- {reason}')
        if signals:
            lines.append('')
            lines.append('Triggered signals:')
            for signal in signals[:6]:
                label = signal.get('signal', 'signal')
                val = signal.get('value') or signal.get('phrase')
                weight = signal.get('weight', 0)
                detail = f' ({val})' if val else ''
                lines.append(f'- {label}{detail}: +{weight}')
        self.ai_risk_reasons.setText('\n'.join(lines))

    def select_encrypt_file(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Select File')
        if path:
            self.selected_file = path
            self.file_label.setText(path)

    def select_decrypt_file(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Select Encrypted File', filter='Encrypted Files (*.enc);;All Files (*)')
        if path:
            self.selected_decrypt_file = path
            self.decrypt_file_label.setText(path)
            try:
                header = inspect_package(path)
                self.decrypt_output.setText(f"Package detected for: {header.get('original_name', 'Unknown file')}")
            except Exception:
                self.decrypt_output.setText('Selected file is not a valid SecureShield package.')

    def select_share_file(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Select Encrypted File', filter='Encrypted Files (*.enc);;All Files (*)')
        if path:
            self.selected_share_file = path
            self.share_file_label.setText(path)

    def select_manifest_file(self):
        path, _ = QFileDialog.getOpenFileName(self, 'Select Share Manifest', filter='Manifest Files (*.json);;All Files (*)')
        if path:
            self.selected_manifest_file = path
            self.access_manifest_input.setText(path)

    def load_selected_share_into_form(self, row: int, _column: int):
        token_item = self.share_table.item(row, 0)
        manifest_item = self.share_table.item(row, 4)
        recipient_item = self.share_table.item(row, 1)
        if token_item:
            self.access_token_input.setText(token_item.text())
        if manifest_item:
            self.access_manifest_input.setText(manifest_item.text())
        if recipient_item:
            self.share_recipient.setText(recipient_item.text())

    def run_dlp_scan(self):
        if not self.file_label.text().strip():
            self.scan_output.setText('Select a file first.')
            self._render_ai_assessment({})
            return
        result = self.dlp_engine.scan_file(self.file_label.text().strip(), self.recipient_input.text().strip())
        assessment = result.get('ai_assessment', {})
        status = 'blocked' if not result['allowed'] else 'warning' if result['warning'] else 'allowed'
        log_action('dlp_scan', self.file_label.text().strip(), status, self.recipient_input.text().strip(), {'matched_rules': result['matched_rules'], 'ai_assessment': assessment}, self.actor)
        lines = [
            f"Allowed: {result['allowed']}",
            f"Warning: {result['warning']}",
            f"External recipients: {', '.join(result['external_recipients']) if result['external_recipients'] else 'None'}",
            f"AI Risk Level: {assessment.get('level', 'Unknown')}",
            f"AI Risk Score: {assessment.get('score', 0)}",
            'Matched Rules:'
        ]
        if result['matched_rules']:
            for rule in result['matched_rules']:
                lines.append(f"- {rule['name']} ({rule['action']})")
        else:
            lines.append('- None')
        self.scan_output.setText('\n'.join(lines))
        self._render_ai_assessment(assessment)
        self.refresh_all()

    def encrypt_action(self):
        file_path = self.file_label.text().strip()
        password = self.password_input.text()
        recipients = self.recipient_input.text().strip()
        if not file_path:
            QMessageBox.warning(self, 'Missing File', 'Select a file first.')
            return
        valid, message = check_password_strength(password)
        if not valid:
            QMessageBox.warning(self, 'Weak Password', message)
            return
        scan_result = self.dlp_engine.scan_file(file_path, recipients)
        self._render_ai_assessment(scan_result.get('ai_assessment', {}))
        if not scan_result['allowed']:
            log_action('encrypt_file', file_path, 'blocked', recipients, {'matched_rules': scan_result['matched_rules'], 'ai_assessment': scan_result.get('ai_assessment', {})}, self.actor)
            self.scan_output.append('\nEncryption blocked by DLP policy.')
            self.refresh_all()
            return
        save_path, _ = QFileDialog.getSaveFileName(self, 'Save Encrypted File', file_path + '.enc', 'Encrypted Files (*.enc)')
        if not save_path:
            return
        try:
            result = encrypt_file(file_path, password, save_path)
            log_action('encrypt_file', file_path, 'success', recipients, {'output_path': result['output_path'], 'warnings': scan_result['matched_rules'], 'ai_assessment': scan_result.get('ai_assessment', {})}, self.actor)
            output = [
                self.scan_output.toPlainText(),
                '',
                'Encryption successful.',
                str(result),
            ]
            self.scan_output.setText('\n'.join([part for part in output if part is not None]))
            self.selected_share_file = result['output_path']
            self.share_file_label.setText(result['output_path'])
            self.refresh_all()
        except Exception as exc:
            friendly = self._friendly_error(exc)
            log_action('encrypt_file', file_path, 'failed', recipients, {'error': friendly}, self.actor)
            QMessageBox.critical(self, 'Encryption Error', friendly)

    def decrypt_action(self):
        file_path = self.decrypt_file_label.text().strip()
        password = self.decrypt_password.text()
        if not file_path:
            QMessageBox.warning(self, 'Missing File', 'Select an encrypted file first.')
            return
        if not password:
            QMessageBox.warning(self, 'Missing Password', 'Enter the decryption password.')
            return
        try:
            header = inspect_package(file_path)
            default_name = header.get('original_name', Path(file_path).stem)
        except Exception:
            default_name = Path(file_path).stem
        save_path, _ = QFileDialog.getSaveFileName(self, 'Save Decrypted File', str(Path(file_path).with_name(default_name)), 'All Files (*)')
        if not save_path:
            return
        try:
            result = decrypt_file(file_path, password, save_path)
            log_action('decrypt_file', file_path, 'success', details={'output_path': result['output_path']}, actor=self.actor)
            self.decrypt_output.setText(f"Decryption successful.\n{result}")
            self.refresh_all()
        except CryptoError as exc:
            message = self._friendly_error(exc)
            log_action('decrypt_file', file_path, 'failed', details={'error': message}, actor=self.actor)
            self.decrypt_output.setText(message)
        except Exception as exc:
            message = self._friendly_error(exc)
            log_action('decrypt_file', file_path, 'failed', details={'error': message}, actor=self.actor)
            self.decrypt_output.setText(message)

    def generate_share(self):
        file_path = self.share_file_label.text().strip()
        recipient = self.share_recipient.text().strip()
        expiry = int(self.share_expiry.value())
        if not file_path:
            self.share_output.setText('Select an encrypted file first.')
            return
        if not recipient:
            self.share_output.setText('Enter a recipient email.')
            return
        try:
            share = create_share(file_path, recipient, expiry)
            log_action('create_share', file_path, 'success', recipient, share, self.actor)
            self.share_output.setText(
                f"Share bundle created successfully.\n\n"
                f"Token: {share['share_id']}\n"
                f"Recipient: {share['recipient']}\n"
                f"Expires At: {share['expires_at']}\n"
                f"Manifest: {share['manifest_path']}\n"
                f"Bundle Folder: {share['bundle_dir']}"
            )
            self.access_manifest_input.setText(share['manifest_path'])
            self.access_token_input.setText(share['share_id'])
            self.selected_manifest_file = share['manifest_path']
            self.refresh_all()
        except ShareError as exc:
            message = self._friendly_error(exc)
            log_action('create_share', file_path, 'failed', recipient, {'error': message}, self.actor)
            self.share_output.setText(message)
        except Exception as exc:
            message = self._friendly_error(exc)
            log_action('create_share', file_path, 'failed', recipient, {'error': message}, self.actor)
            self.share_output.setText(message)

    def validate_selected_manifest(self):
        manifest_path = self.access_manifest_input.text().strip()
        if not manifest_path:
            manifest_path, _ = QFileDialog.getOpenFileName(self, 'Select Share Manifest', filter='Manifest Files (*.json);;All Files (*)')
            if not manifest_path:
                return
            self.access_manifest_input.setText(manifest_path)
        try:
            manifest = validate_manifest(manifest_path)
            result = manifest.get('status', 'active')
            log_action('validate_share', manifest_path, result, manifest.get('recipient', ''), manifest, self.actor)
            self.share_output.setText(f"Manifest status: {manifest.get('status')}\n\n{manifest}")
            self.refresh_all()
        except Exception as exc:
            message = self._friendly_error(exc)
            log_action('validate_share', manifest_path, 'failed', details={'error': message}, actor=self.actor)
            self.share_output.setText(message)

    def access_share(self):
        manifest_path = self.access_manifest_input.text().strip()
        token = self.access_token_input.text().strip()
        password = self.access_password.text()
        if not password:
            self.access_output.setText('Enter the decryption password.')
            return
        share, status = resolve_share(token=token or None, manifest_path=manifest_path or None)
        if not share:
            self.access_output.setText(status)
            log_action('access_share', manifest_path or token, 'failed', details={'error': status}, actor=self.actor)
            self.refresh_all()
            return
        try:
            header = inspect_package(share['encrypted_file_path'])
            default_name = header.get('original_name', Path(share['encrypted_file_path']).stem)
            save_path, _ = QFileDialog.getSaveFileName(self, 'Save Decrypted Shared File', str(Path(share['encrypted_file_path']).with_name(default_name)), 'All Files (*)')
            if not save_path:
                return
            result = decrypt_file(share['encrypted_file_path'], password, save_path)
            mark_share_used(share['token'], share['manifest_path'])
            log_action('access_share', share['encrypted_file_path'], 'success', share.get('recipient', ''), {'output_path': result['output_path'], 'token': share['token']}, self.actor)
            self.access_output.setText(f"Access granted.\n\n{result}")
            self.refresh_all()
        except Exception as exc:
            message = self._friendly_error(exc)
            log_action('access_share', share['encrypted_file_path'], 'failed', share.get('recipient', ''), {'error': message, 'token': share['token']}, self.actor)
            self.access_output.setText(message)
            self.refresh_all()

    def add_policy(self):
        name = self.policy_name.text().strip()
        pattern = self.policy_pattern.text().strip()
        if not name or not pattern:
            QMessageBox.warning(self, 'Missing Data', 'Policy name and pattern are required.')
            return
        self.db.add_policy(
            name=name,
            rule_type=self.policy_type.currentText(),
            pattern=pattern,
            action=self.policy_action.currentText(),
            description=self.policy_desc.text().strip(),
            is_enabled=self.policy_enabled.isChecked(),
        )
        log_action('add_policy', name, 'success', details={'rule_type': self.policy_type.currentText()}, actor=self.actor)
        self.policy_name.clear()
        self.policy_pattern.clear()
        self.policy_desc.clear()
        self.refresh_policies_table()
        self.refresh_all()

    def toggle_policy(self):
        row = self.policy_table.currentRow()
        if row < 0:
            return
        policy_id = int(self.policy_table.item(row, 0).text())
        enabled = self.policy_table.item(row, 5).text() != 'Yes'
        self.db.update_policy_status(policy_id, enabled)
        log_action('toggle_policy', str(policy_id), 'success', details={'enabled': enabled}, actor=self.actor)
        self.refresh_policies_table()
        self.refresh_all()

    def delete_policy(self):
        row = self.policy_table.currentRow()
        if row < 0:
            return
        policy_id = int(self.policy_table.item(row, 0).text())
        self.db.delete_policy(policy_id)
        log_action('delete_policy', str(policy_id), 'success', actor=self.actor)
        self.refresh_policies_table()
        self.refresh_all()

    def refresh_policies_table(self):
        policies = self.db.get_policies()
        self.policy_table.setRowCount(len(policies))
        for row, policy in enumerate(policies):
            self.policy_table.setItem(row, 0, QTableWidgetItem(str(policy['id'])))
            self.policy_table.setItem(row, 1, QTableWidgetItem(policy['name']))
            self.policy_table.setItem(row, 2, QTableWidgetItem(policy['rule_type']))
            self.policy_table.setItem(row, 3, QTableWidgetItem(policy['pattern']))
            self.policy_table.setItem(row, 4, QTableWidgetItem(policy['action']))
            self.policy_table.setItem(row, 5, QTableWidgetItem('Yes' if int(policy['is_enabled']) else 'No'))
        self.policy_table.resizeRowsToContents()

    def refresh_logs_table(self):
        logs = self.db.get_audit_logs(limit=500)
        self.logs_table.setRowCount(len(logs))
        for row, entry in enumerate(logs):
            values = [
                entry['timestamp'],
                entry['actor'],
                entry['action'],
                entry.get('file_path') or '',
                entry.get('recipient') or '',
                entry['result'],
                str(entry.get('details') or {}),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if col == 5:
                    if value == 'success':
                        item.setForeground(Qt.green)
                    elif value in ('failed', 'blocked', 'expired'):
                        item.setForeground(Qt.red)
                self.logs_table.setItem(row, col, item)
        self.logs_table.resizeRowsToContents()

    def refresh_shares_table(self):
        shares = self.db.get_shares()
        self.share_table.setRowCount(len(shares))
        for row, share in enumerate(shares):
            values = [
                share['token'],
                share.get('recipient') or '',
                share['expires_at'],
                share['status'],
                share['manifest_path'],
            ]
            for col, value in enumerate(values):
                self.share_table.setItem(row, col, QTableWidgetItem(str(value)))
        self.share_table.resizeRowsToContents()

    def refresh_dashboard(self):
        stats = get_stats()
        self.encrypt_count.setText(str(stats['encrypt_success']))
        self.decrypt_count.setText(str(stats['decrypt_success']))
        self.dlp_count.setText(str(stats['dlp_block']))
        self.share_count.setText(str(stats['shares_created']))

        logs = get_recent_activity(limit=10)
        if not logs:
            self.recent_box.setText('No activity yet.')
        else:
            chunks = []
            for entry in logs:
                chunks.append(
                    f"{entry['timestamp']}\n"
                    f"Action: {entry['action']}\n"
                    f"File: {entry.get('file_path') or '-'}\n"
                    f"Recipient: {entry.get('recipient') or '-'}\n"
                    f"Result: {entry['result']}\n"
                    f"{'-' * 45}"
                )
            self.recent_box.setText('\n'.join(chunks))

        self.figure.clear()
        axis = self.figure.add_subplot(111)
        axis.bar(
            ['Encrypt', 'Decrypt', 'DLP Block', 'Shares'],
            [stats['encrypt_success'], stats['decrypt_success'], stats['dlp_block'], stats['shares_created']],
        )
        axis.set_facecolor('#0b1220')
        self.figure.patch.set_facecolor('#0b1220')
        axis.tick_params(colors='white')
        axis.set_title('Activity Overview', color='white')
        self.chart_canvas.draw_idle()

    def export_logs(self):
        path = export_audit_csv()
        QMessageBox.information(self, 'Export Complete', f'Audit CSV saved to:\n{path}')

    def refresh_all(self):
        self.refresh_dashboard()
        self.refresh_logs_table()
        self.refresh_policies_table()
        self.refresh_shares_table()


def run_app():
    app = QApplication(sys.argv)
    app.setStyleSheet(
        '''
        QWidget {
            background-color: #0b1220;
            color: #e5e7eb;
            font-size: 13px;
            font-family: Segoe UI;
        }
        QFrame#sidebarCard, QFrame#metricCard, QFrame#aiRiskCard, QTextEdit, QLineEdit, QTableWidget, QSpinBox, QComboBox {
            background-color: #111827;
            border: 1px solid #1f2937;
            border-radius: 12px;
            padding: 8px;
        }
        QLineEdit, QSpinBox, QComboBox {
            padding-top: 6px;
            padding-bottom: 6px;
        }
        QPushButton {
            background-color: #111827;
            border: 1px solid #1f2937;
            border-radius: 12px;
            padding: 10px 14px;
            color: #e5e7eb;
        }
        QPushButton:hover {
            border: 1px solid #38e6e1;
        }
        QHeaderView::section {
            background-color: #0f172a;
            color: #38e6e1;
            padding: 8px;
            border: none;
        }
        QScrollArea {
            border: none;
            background: transparent;
        }
        '''
    )
    window = MainWindow()
    window.show()
    sys.exit(app.exec_())
