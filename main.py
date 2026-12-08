"""
Crypt - Data Recovery / Known-Plaintext Transform Finder (Qt6 / PySide6).
Faithfully reconstructed from 穷举.exe (CryptClass).
"""

from __future__ import annotations

import sys
import time
from typing import List, Optional

from PySide6.QtCore import QRegularExpression, QThread, Qt, Signal
from PySide6.QtGui import QAction, QRegularExpressionValidator
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from crypto_core import (
    TreeNode,
    align_pair,
    bruteforce_decrypt,
    normal_decrypt,
    parse_hex_bytes,
)


class BruteForceWorker(QThread):
    """Runs ADD and XOR brute-force searches in a background thread."""

    progress = Signal(str)
    finished_results = Signal(list, list, float)  # add_nodes, xor_nodes, elapsed_sec

    def __init__(self, cipher: bytes, plain: bytes, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._cipher = cipher
        self._plain = plain
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def _is_cancelled(self) -> bool:
        return self._cancelled

    def run(self) -> None:
        t0 = time.perf_counter()

        def on_add_progress(done: int, total: int) -> None:
            self.progress.emit(f"正在穷举 ADD ({done}/{total})...")

        def on_xor_progress(done: int, total: int) -> None:
            self.progress.emit(f"正在穷举 XOR ({done}/{total})...")

        add_nodes = bruteforce_decrypt(
            self._cipher,
            self._plain,
            mode="add",
            cancel_check=self._is_cancelled,
            progress_cb=on_add_progress,
        )
        xor_nodes = (
            []
            if self._cancelled
            else bruteforce_decrypt(
                self._cipher,
                self._plain,
                mode="xor",
                cancel_check=self._is_cancelled,
                progress_cb=on_xor_progress,
            )
        )
        elapsed = time.perf_counter() - t0
        self.finished_results.emit(add_nodes, xor_nodes, elapsed)


def _build_qtree_item(node: TreeNode) -> QTreeWidgetItem:
    item = QTreeWidgetItem(list(node.cols))
    for child in node.children:
        item.addChild(_build_qtree_item(child))
    return item


def _apply_expansion(item: QTreeWidgetItem, node: TreeNode) -> None:
    if node.expanded:
        item.setExpanded(True)
    for idx, child_node in enumerate(node.children):
        _apply_expansion(item.child(idx), child_node)


class CryptWindow(QMainWindow):
    """Main window replicating the original CryptClass UI."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._worker: Optional[BruteForceWorker] = None
        self._setup_ui()

    def _setup_ui(self) -> None:
        self.setObjectName("CryptClass")
        self.setWindowTitle("Crypt")
        self.resize(613, 382)

        central = QWidget(self)
        central.setObjectName("centralWidget")
        self.setCentralWidget(central)

        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(8, 6, 8, 6)
        root_layout.setSpacing(6)

        # Top control bar (matches original widget layout)
        top_widget = QWidget(central)
        top_widget.setObjectName("widget")
        top_layout = QHBoxLayout(top_widget)
        top_layout.setContentsMargins(2, 0, 2, 0)
        top_layout.setSpacing(8)

        hex_validator = QRegularExpressionValidator(QRegularExpression(r"[A-Fa-f0-9]{1,}"), self)

        self.label = QLabel("密文：", top_widget)
        self.label.setObjectName("label")

        self.cipher_edit = QLineEdit("11223344", top_widget)
        self.cipher_edit.setObjectName("CipherEdit")
        self.cipher_edit.setValidator(hex_validator)
        self.cipher_edit.setMinimumWidth(113)

        self.label_2 = QLabel("明文：", top_widget)
        self.label_2.setObjectName("label_2")

        self.plain_edit = QLineEdit("44332211", top_widget)
        self.plain_edit.setObjectName("PlainEdit")
        self.plain_edit.setValidator(hex_validator)
        self.plain_edit.setMinimumWidth(113)

        self.decrypt_btn = QPushButton("正常解密", top_widget)
        self.decrypt_btn.setObjectName("DecryptBtn")
        self.decrypt_btn.setFixedHeight(36)
        self.decrypt_btn.setMinimumWidth(81)

        self.decrypt_btn_2 = QPushButton("穷举解密", top_widget)
        self.decrypt_btn_2.setObjectName("DecryptBtn_2")
        self.decrypt_btn_2.setFixedHeight(36)
        self.decrypt_btn_2.setMinimumWidth(81)

        top_layout.addWidget(self.label)
        top_layout.addWidget(self.cipher_edit, 1)
        top_layout.addWidget(self.label_2)
        top_layout.addWidget(self.plain_edit, 1)
        top_layout.addWidget(self.decrypt_btn)
        top_layout.addWidget(self.decrypt_btn_2)

        # Result tree (exact 6 columns from original binary)
        self.result_tree = QTreeWidget(central)
        self.result_tree.setObjectName("ResultTree")
        self.result_tree.setHeaderLabels(
            ["结果", "解密方式", "解密方式", "解密方式", "解密方式", "解密方式/说明"]
        )
        self.result_tree.header().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.result_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.result_tree.customContextMenuRequested.connect(self._on_tree_context_menu)

        root_layout.addWidget(top_widget)
        root_layout.addWidget(self.result_tree, 1)

        # MenuBar & StatusBar (present in original UI)
        self.menuBar().setObjectName("menuBar")
        self.statusBar().setObjectName("statusBar")
        self.statusBar().showMessage("就绪 - 请输入十六进制密文与明文")

        # Tab order matching original setupUi
        QWidget.setTabOrder(self.cipher_edit, self.plain_edit)
        QWidget.setTabOrder(self.plain_edit, self.decrypt_btn)
        QWidget.setTabOrder(self.decrypt_btn, self.decrypt_btn_2)
        QWidget.setTabOrder(self.decrypt_btn_2, self.result_tree)

        # Signals
        self.decrypt_btn.clicked.connect(self.on_decrypt_btn_clicked)
        self.decrypt_btn_2.clicked.connect(self.on_decrypt_btn_2_clicked)

    def _get_aligned_inputs(self):
        cipher = parse_hex_bytes(self.cipher_edit.text())
        plain = parse_hex_bytes(self.plain_edit.text())
        return align_pair(cipher, plain)

    def _cancel_running_worker(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self._worker.wait()
            self._worker = None

    def on_decrypt_btn_clicked(self) -> None:
        """正常解密"""
        self._cancel_running_worker()
        self.result_tree.clear()

        cipher, plain = self._get_aligned_inputs()
        if not cipher or not plain:
            self.statusBar().showMessage("请输入有效的十六进制密文和明文")
            return

        t0 = time.perf_counter()
        nodes = normal_decrypt(cipher, plain)
        for node in nodes:
            item = _build_qtree_item(node)
            self.result_tree.addTopLevelItem(item)
            _apply_expansion(item, node)
        elapsed = (time.perf_counter() - t0) * 1000.0
        self.statusBar().showMessage(
            f"正常解密完成：共 {len(nodes)} 组结果（字节长度 {len(cipher)}，耗时 {elapsed:.1f} ms）"
        )

    def on_decrypt_btn_2_clicked(self) -> None:
        """穷举解密"""
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self.decrypt_btn_2.setText("穷举解密")
            self.statusBar().showMessage("正在取消穷举...")
            return

        self.result_tree.clear()
        cipher, plain = self._get_aligned_inputs()
        if not cipher or not plain:
            self.statusBar().showMessage("请输入有效的十六进制密文和明文")
            return

        self.decrypt_btn.setEnabled(False)
        self.decrypt_btn_2.setText("停止穷举")
        self.statusBar().showMessage("正在执行穷举解密...")

        self._worker = BruteForceWorker(cipher, plain, self)
        self._worker.progress.connect(self.statusBar().showMessage)
        self._worker.finished_results.connect(self._on_bruteforce_finished)
        self._worker.start()

    def _on_bruteforce_finished(
        self, add_nodes: List[TreeNode], xor_nodes: List[TreeNode], elapsed: float
    ) -> None:
        self.decrypt_btn.setEnabled(True)
        self.decrypt_btn_2.setText("穷举解密")

        add_root = QTreeWidgetItem(["ADD穷举结果集"])
        xor_root = QTreeWidgetItem(["XOR穷举结果集"])
        for node in add_nodes:
            add_root.addChild(_build_qtree_item(node))
        for node in xor_nodes:
            xor_root.addChild(_build_qtree_item(node))

        self.result_tree.addTopLevelItem(add_root)
        self.result_tree.addTopLevelItem(xor_root)
        add_root.setExpanded(True)
        xor_root.setExpanded(True)

        self.statusBar().showMessage(
            f"穷举解密完成：ADD {len(add_nodes)} 条，XOR {len(xor_nodes)} 条（耗时 {elapsed:.2f} s）"
        )
        self._worker = None

    def _on_tree_context_menu(self, pos) -> None:
        item = self.result_tree.itemAt(pos)
        if item is None:
            return
        col = self.result_tree.currentColumn()
        menu = QMenu(self)
        copy_cell = QAction("复制当前单元格", self)
        copy_row = QAction("复制整行", self)
        copy_cell.triggered.connect(
            lambda: QApplication.clipboard().setText(item.text(col))
        )
        copy_row.triggered.connect(
            lambda: QApplication.clipboard().setText(
                "\t".join(item.text(i) for i in range(self.result_tree.columnCount()) if item.text(i))
            )
        )
        menu.addAction(copy_cell)
        menu.addAction(copy_row)
        menu.exec(self.result_tree.viewport().mapToGlobal(pos))

    def closeEvent(self, event) -> None:
        self._cancel_running_worker()
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    win = CryptWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
