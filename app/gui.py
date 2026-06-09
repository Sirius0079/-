import sys
import asyncio
import os
import shutil
import csv
import json
from typing import Optional
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                             QPushButton, QLabel, QLineEdit, QTableWidget, QTableWidgetItem,
                             QHeaderView, QTabWidget, QCheckBox, QComboBox, QFileDialog,
                             QProgressBar, QFrame, QSplitter, QMessageBox, QStackedWidget,
                             QGroupBox, QFontComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit,
                             QStyle, QDialog, QDialogButtonBox, QScrollArea, QToolButton, QToolBox, QGraphicsDropShadowEffect, QMenu)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QSize, QEvent, QUrl, QTimer
from PyQt6.QtGui import QIcon, QFont, QColor, QPalette, QBrush, QPixmap, QAction, QPainter, QDesktopServices, QKeySequence, QGuiApplication
from PyQt6.QtWidgets import QStyledItemDelegate
import requests
try:
    import socks
except Exception:
    socks = None

# Relative imports for package structure
from .scanner import AsyncPortScanner, ProxyConfig
from . import updater as fingerprint_updater
from . import fofa
from . import settings_store
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
from .remote_runner import RemoteRunner
from .bridge_pathscan import PathEnumWorker
from .bridge_subscan import SubdomainWorker

# --- Themes ---
THEMES = {
    'Dracula': """
        QMainWindow { background-color: #282a36; border-image: none; }
        QWidget { color: #f8f8f2; font-size: 14px; }
        QFrame#SideBar { background-color: #21222c; border-right: 1px solid #44475a; }
        QPushButton { background-color: #44475a; color: #f8f8f2; border: 1px solid #6272a4; padding: 10px 20px; border-radius: 6px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: #6272a4; }
        QPushButton:pressed { background-color: #bd93f9; color: #282a36; }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: #282a36; color: #f8f8f2; border: 1px solid #6272a4; border-radius: 4px; padding: 5px; selection-background-color: #bd93f9; selection-color: #282a36; }
        QComboBox QAbstractItemView { background-color: #282a36; color: #f8f8f2; selection-background-color: #bd93f9; selection-color: #282a36; }
        QHeaderView::section { background-color: #44475a; color: #8be9fd; border: none; padding: 6px; font-weight: bold; }
        QTableCornerButton::section { background-color: #44475a; border: none; }
        QProgressBar { border: 1px solid #6272a4; border-radius: 4px; text-align: center; color: #f8f8f2; background-color: #44475a; padding: 2px; }
        QProgressBar::chunk { background-color: #50fa7b; }
        QGroupBox { border: 1px solid #6272a4; border-radius: 6px; margin-top: 1.5em; font-weight: bold; padding-top: 10px; }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #bd93f9; }
        QTabWidget::pane { border: 1px solid #6272a4; background: #282a36; }
        QTabBar::tab { background: #44475a; color: #f8f8f2; border: 1px solid #6272a4; padding: 8px 12px; margin-right: 2px; border-top-left-radius: 4px; border-top-right-radius: 4px; }
        QTabBar::tab:selected { background: #6272a4; color: #50fa7b; font-weight: bold; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #f8f8f2; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #6272a4; border-radius: 4px; background: #282a36; }
        QCheckBox::indicator:checked { background: #50fa7b; border-color: #50fa7b; }
        QRadioButton { spacing: 5px; color: #f8f8f2; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 1px solid #6272a4; border-radius: 9px; background: #282a36; }
        QRadioButton::indicator:checked { background: #50fa7b; border-color: #50fa7b; }
        QScrollBar:vertical { border: none; background: #282a36; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: #44475a; min-height: 20px; border-radius: 6px; }
        QScrollBar::handle:vertical:hover { background: #6272a4; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: #282a36; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: #44475a; min-width: 20px; border-radius: 6px; }
        QScrollBar::handle:horizontal:hover { background: #6272a4; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #282a36; color: #f8f8f2; }
        QMessageBox QLabel { color: #f8f8f2; }
    """,
    'CyberPunk': """
        QMainWindow { background-color: #0b0c15; border-image: none; }
        QWidget { color: #00f3ff; font-size: 14px; }
        QFrame#SideBar { background-color: #050608; border-right: 1px solid #ff00ff; }
        QPushButton { background-color: #1a1b26; color: #00f3ff; border: 1px solid #00f3ff; padding: 10px 20px; border-radius: 2px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: #00f3ff; color: #000000; }
        QPushButton:pressed { background-color: #ff00ff; color: #000000; border-color: #ff00ff; }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: #0b0c15; color: #ffee00; border: 1px solid #00f3ff; padding: 5px; selection-background-color: #ff00ff; selection-color: #000000; }
        QComboBox QAbstractItemView { background-color: #0b0c15; color: #ffee00; selection-background-color: #ff00ff; selection-color: #000000; }
        QHeaderView::section { background-color: #1a1b26; color: #ff00ff; border: 1px solid #00f3ff; padding: 6px; text-transform: uppercase; }
        QTableCornerButton::section { background-color: #1a1b26; border: 1px solid #00f3ff; }
        QProgressBar { border: 1px solid #00f3ff; text-align: center; color: #00f3ff; background-color: #0b0c15; padding: 2px; }
        QProgressBar::chunk { background-color: #ff00ff; }
        QGroupBox { border: 1px solid #00f3ff; margin-top: 1.5em; font-weight: bold; padding-top: 10px; }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #ffee00; background-color: #0b0c15; }
        QTabWidget::pane { border: 1px solid #00f3ff; background: #0b0c15; }
        QTabBar::tab { background: #1a1b26; color: #00f3ff; border: 1px solid #00f3ff; padding: 8px 12px; margin-right: 2px; }
        QTabBar::tab:selected { background: #00f3ff; color: #000000; font-weight: bold; border-bottom: 2px solid #ff00ff; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #00f3ff; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #00f3ff; background: #0b0c15; }
        QCheckBox::indicator:checked { background: #00f3ff; border-color: #00f3ff; }
        QRadioButton { spacing: 5px; color: #00f3ff; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 1px solid #00f3ff; border-radius: 9px; background: #0b0c15; }
        QRadioButton::indicator:checked { background: #00f3ff; border-color: #00f3ff; }
        QScrollBar:vertical { border: none; background: #0b0c15; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: #1a1b26; min-height: 20px; border: 1px solid #00f3ff; }
        QScrollBar::handle:vertical:hover { background: #00f3ff; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: #0b0c15; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: #1a1b26; min-width: 20px; border: 1px solid #00f3ff; }
        QScrollBar::handle:horizontal:hover { background: #00f3ff; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #0b0c15; color: #00f3ff; }
        QMessageBox QLabel { color: #00f3ff; }
    """,
    'Light': """
        QMainWindow { background-color: #f5f5f7; border-image: none; }
        QWidget { color: #333333; font-size: 14px; }
        QFrame#SideBar { background-color: #ffffff; border-right: 1px solid #d1d1d6; }
        QPushButton { background-color: #007aff; color: white; border: none; padding: 10px 20px; border-radius: 6px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: #0062cc; }
        QPushButton:pressed { background-color: #004999; }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: #ffffff; color: #333333; border: 1px solid #d1d1d6; border-radius: 6px; padding: 5px; selection-background-color: #007aff; selection-color: white; }
        QComboBox QAbstractItemView { background-color: #ffffff; color: #333333; selection-background-color: #007aff; selection-color: white; }
        QHeaderView::section { background-color: #e5e5ea; color: #333333; border: none; padding: 6px; font-weight: bold; }
        QTableCornerButton::section { background-color: #e5e5ea; border: none; }
        QProgressBar { border: 1px solid #d1d1d6; border-radius: 4px; text-align: center; color: #333333; background-color: #e5e5ea; padding: 2px; }
        QProgressBar::chunk { background-color: #007aff; }
        QGroupBox { border: 1px solid #d1d1d6; border-radius: 6px; margin-top: 1.5em; font-weight: bold; padding-top: 10px; }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #007aff; }
        QTabWidget::pane { border: 1px solid #d1d1d6; background: #ffffff; }
        QTabBar::tab { background: #e5e5ea; color: #333333; border: 1px solid #d1d1d6; padding: 8px 12px; margin-right: 2px; border-top-left-radius: 6px; border-top-right-radius: 6px; }
        QTabBar::tab:selected { background: #ffffff; color: #007aff; font-weight: bold; border-bottom: 2px solid #007aff; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #333333; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #d1d1d6; border-radius: 4px; background: #ffffff; }
        QCheckBox::indicator:checked { background: #007aff; border-color: #007aff; }
        QRadioButton { spacing: 5px; color: #333333; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 1px solid #d1d1d6; border-radius: 9px; background: #ffffff; }
        QRadioButton::indicator:checked { background: #007aff; border-color: #007aff; }
        QScrollBar:vertical { border: none; background: #f5f5f7; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: #c7c7cc; min-height: 20px; border-radius: 6px; }
        QScrollBar::handle:vertical:hover { background: #aeaeb2; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: #f5f5f7; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: #c7c7cc; min-width: 20px; border-radius: 6px; }
        QScrollBar::handle:horizontal:hover { background: #aeaeb2; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #f5f5f7; color: #333333; }
        QMessageBox QLabel { color: #333333; }
    """,
    'Naruto': """
        QMainWindow { background-color: #fffbe6; border-image: none; } /* Light cream/orange tint */
        QWidget { color: #2c2c2c; font-size: 14px; }
        QFrame#SideBar { background-color: #ffaa00; border-right: 2px solid #e65100; } /* Orange Sidebar */
        QPushButton { background-color: #e65100; color: white; border: 2px solid #bf360c; padding: 10px 20px; border-radius: 12px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: #ff6d00; }
        QPushButton:pressed { background-color: #bf360c; }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: #ffffff; color: #2c2c2c; border: 2px solid #ffca28; border-radius: 6px; padding: 5px; selection-background-color: #e65100; selection-color: white; }
        QComboBox QAbstractItemView { background-color: #ffffff; color: #2c2c2c; selection-background-color: #e65100; selection-color: white; }
        QHeaderView::section { background-color: #ffe082; color: #e65100; border: none; padding: 8px; font-weight: bold; }
        QTableCornerButton::section { background-color: #ffe082; border: none; }
        QProgressBar { border: 2px solid #ffca28; border-radius: 8px; text-align: center; color: #2c2c2c; background-color: white; padding: 2px; }
        QProgressBar::chunk { background-color: #e65100; border-radius: 6px; }
        QGroupBox { border: 2px solid #e65100; border-radius: 8px; margin-top: 1.5em; font-weight: bold; padding-top: 10px; }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #e65100; }
        QTabWidget::pane { border: 2px solid #ffca28; background: #fffbe6; }
        QTabBar::tab { background: #ffe082; color: #e65100; border: 2px solid #ffca28; padding: 8px 12px; margin-right: 2px; border-top-left-radius: 8px; border-top-right-radius: 8px; }
        QTabBar::tab:selected { background: #e65100; color: white; font-weight: bold; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #2c2c2c; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 2px solid #ffca28; border-radius: 4px; background: #ffffff; }
        QCheckBox::indicator:checked { background: #e65100; border-color: #e65100; }
        QRadioButton { spacing: 5px; color: #2c2c2c; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 2px solid #ffca28; border-radius: 9px; background: #ffffff; }
        QRadioButton::indicator:checked { background: #e65100; border-color: #e65100; }
        QScrollBar:vertical { border: none; background: #fffbe6; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: #ffe082; min-height: 20px; border-radius: 6px; }
        QScrollBar::handle:vertical:hover { background: #ffca28; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: #fffbe6; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: #ffe082; min-width: 20px; border-radius: 6px; }
        QScrollBar::handle:horizontal:hover { background: #ffca28; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #fffbe6; color: #2c2c2c; }
        QMessageBox QLabel { color: #2c2c2c; }
    """,
    'Fresh': """
        QMainWindow { background-color: #f0f9f0; border-image: none; }
        QWidget { color: #2e4a2e; font-size: 14px; }
        QFrame#SideBar { background-color: #e8f5e9; border-right: 1px solid #a5d6a7; }
        QPushButton { background-color: #4caf50; color: white; border: none; padding: 10px 20px; border-radius: 6px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: #66bb6a; }
        QPushButton:pressed { background-color: #388e3c; }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: #ffffff; color: #2e4a2e; border: 1px solid #a5d6a7; border-radius: 6px; padding: 5px; selection-background-color: #81c784; selection-color: white; }
        QComboBox QAbstractItemView { background-color: #ffffff; color: #2e4a2e; selection-background-color: #81c784; selection-color: white; }
        QHeaderView::section { background-color: #c8e6c9; color: #2e4a2e; border: none; padding: 6px; }
        QTableCornerButton::section { background-color: #c8e6c9; border: none; }
        QProgressBar { border: 1px solid #a5d6a7; border-radius: 4px; text-align: center; color: #2e4a2e; background-color: white; padding: 2px; }
        QProgressBar::chunk { background-color: #4caf50; }
        QGroupBox { border: 1px solid #a5d6a7; border-radius: 4px; margin-top: 1.5em; font-weight: bold; padding-top: 10px; }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #2e4a2e; }
        QTabWidget::pane { border: 1px solid #a5d6a7; background: #f0f9f0; }
        QTabBar::tab { background: #c8e6c9; color: #2e4a2e; border: 1px solid #a5d6a7; padding: 8px 12px; margin-right: 2px; border-top-left-radius: 6px; border-top-right-radius: 6px; }
        QTabBar::tab:selected { background: #4caf50; color: white; font-weight: bold; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #2e4a2e; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #a5d6a7; border-radius: 4px; background: #ffffff; }
        QCheckBox::indicator:checked { background: #4caf50; border-color: #4caf50; }
        QRadioButton { spacing: 5px; color: #2e4a2e; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 1px solid #a5d6a7; border-radius: 9px; background: #ffffff; }
        QRadioButton::indicator:checked { background: #4caf50; border-color: #4caf50; }
        QScrollBar:vertical { border: none; background: #f0f9f0; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: #a5d6a7; min-height: 20px; border-radius: 6px; }
        QScrollBar::handle:vertical:hover { background: #81c784; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: #f0f9f0; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: #a5d6a7; min-width: 20px; border-radius: 6px; }
        QScrollBar::handle:horizontal:hover { background: #81c784; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #e8f5e9; color: #2e4a2e; }
        QMessageBox QLabel { color: #2e4a2e; }
    """,
    'Anime Forest': """
        QMainWindow { background-color: #0a1a0a; border-image: none; }
        QWidget { color: #e0f2f1; font-size: 14px; }
        QWidget#ContentPage { background-color: rgba(0, 20, 0, 0.7); border-radius: 10px; margin: 10px; }
        QFrame#SideBar { background-color: rgba(0, 40, 0, 0.7); border-right: 1px solid #4caf50; }
        QPushButton { background-color: rgba(27, 94, 32, 0.7); color: #e8f5e9; border: 1px solid #4caf50; padding: 10px 20px; border-radius: 6px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: rgba(46, 125, 50, 0.8); }
        QPushButton:pressed { background-color: rgba(76, 175, 80, 0.9); }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: rgba(0, 0, 0, 0.6); color: #e0f2f1; border: 1px solid #81c784; border-radius: 4px; padding: 5px; selection-background-color: #4caf50; selection-color: white; }
        QComboBox QAbstractItemView { background-color: rgba(27, 94, 32, 0.9); color: #e0f2f1; selection-background-color: #4caf50; selection-color: white; }
        QHeaderView::section { background-color: rgba(27, 94, 32, 0.8); color: #a5d6a7; border: none; padding: 6px; font-weight: bold; }
        QTableCornerButton::section { background-color: rgba(27, 94, 32, 0.8); border: none; }
        QProgressBar { border: 1px solid #81c784; border-radius: 4px; text-align: center; color: #e0f2f1; background-color: rgba(0, 0, 0, 0.5); padding: 2px; }
        QProgressBar::chunk { background-color: #66bb6a; }
        QGroupBox { border: 1px solid #81c784; border-radius: 6px; margin-top: 1.5em; font-weight: bold; padding-top: 10px; background-color: rgba(0, 20, 0, 0.4); }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #a5d6a7; background-color: transparent; }
        QTabWidget::pane { border: 1px solid #81c784; background-color: rgba(0, 20, 0, 0.4); border-radius: 6px; }
        QTabBar::tab { background: rgba(27, 94, 32, 0.6); color: #a5d6a7; border: 1px solid #4caf50; padding: 8px 12px; margin-right: 2px; border-top-left-radius: 6px; border-top-right-radius: 6px; }
        QTabBar::tab:selected { background: rgba(76, 175, 80, 0.8); color: white; font-weight: bold; border-bottom: none; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #e0f2f1; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #81c784; border-radius: 4px; background: rgba(0, 0, 0, 0.6); }
        QCheckBox::indicator:checked { background: #4caf50; border-color: #4caf50; }
        QRadioButton { spacing: 5px; color: #e0f2f1; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 1px solid #81c784; border-radius: 9px; background: rgba(0, 0, 0, 0.6); }
        QRadioButton::indicator:checked { background: #4caf50; border-color: #4caf50; }
        QScrollBar:vertical { border: none; background: transparent; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: rgba(27, 94, 32, 0.6); min-height: 20px; border-radius: 6px; }
        QScrollBar::handle:vertical:hover { background: rgba(76, 175, 80, 0.8); }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: transparent; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: rgba(27, 94, 32, 0.6); min-width: 20px; border-radius: 6px; }
        QScrollBar::handle:horizontal:hover { background: rgba(76, 175, 80, 0.8); }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #1b5e20; color: #e0f2f1; }
        QMessageBox QLabel { color: #e0f2f1; }
    """,
    'Anime City': """
        QMainWindow { background-color: #0a0f1a; border-image: none; }
        QWidget { color: #e1f5fe; font-size: 14px; }
        QWidget#ContentPage { background-color: rgba(0, 10, 30, 0.7); border-radius: 10px; margin: 10px; }
        QFrame#SideBar { background-color: rgba(0, 20, 40, 0.7); border-right: 1px solid #03a9f4; }
        QPushButton { background-color: rgba(1, 87, 155, 0.7); color: #e1f5fe; border: 1px solid #03a9f4; padding: 10px 20px; border-radius: 6px; font-weight: bold; min-width: 80px; }
        QPushButton:hover { background-color: rgba(3, 169, 244, 0.8); }
        QPushButton:pressed { background-color: rgba(2, 119, 189, 0.9); }
        QLineEdit, QComboBox, QTableWidget, QSpinBox { background-color: rgba(0, 0, 0, 0.6); color: #e1f5fe; border: 1px solid #4fc3f7; border-radius: 4px; padding: 5px; selection-background-color: #03a9f4; selection-color: white; }
        QComboBox QAbstractItemView { background-color: rgba(1, 87, 155, 0.9); color: #e1f5fe; selection-background-color: #03a9f4; selection-color: white; }
        QHeaderView::section { background-color: rgba(1, 87, 155, 0.8); color: #81d4fa; border: none; padding: 6px; font-weight: bold; }
        QTableCornerButton::section { background-color: rgba(1, 87, 155, 0.8); border: none; }
        QProgressBar { border: 1px solid #4fc3f7; border-radius: 4px; text-align: center; color: #e1f5fe; background-color: rgba(0, 0, 0, 0.5); padding: 2px; }
        QProgressBar::chunk { background-color: #29b6f6; }
        QGroupBox { border: 1px solid #4fc3f7; border-radius: 6px; margin-top: 1.5em; font-weight: bold; padding-top: 10px; background-color: rgba(0, 10, 30, 0.4); }
        QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left; padding: 0 5px; color: #81d4fa; background-color: transparent; }
        QTabWidget::pane { border: 1px solid #4fc3f7; background-color: rgba(0, 10, 30, 0.4); border-radius: 6px; }
        QTabBar::tab { background: rgba(1, 87, 155, 0.6); color: #81d4fa; border: 1px solid #03a9f4; padding: 8px 12px; margin-right: 2px; border-top-left-radius: 6px; border-top-right-radius: 6px; }
        QTabBar::tab:selected { background: rgba(3, 169, 244, 0.8); color: white; font-weight: bold; border-bottom: none; }
        QLabel { background: transparent; border: none; }
        QCheckBox { spacing: 5px; color: #e1f5fe; background: transparent; }
        QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid #4fc3f7; border-radius: 4px; background: rgba(0, 0, 0, 0.6); }
        QCheckBox::indicator:checked { background: #03a9f4; border-color: #03a9f4; }
        QRadioButton { spacing: 5px; color: #e1f5fe; background: transparent; }
        QRadioButton::indicator { width: 18px; height: 18px; border: 1px solid #4fc3f7; border-radius: 9px; background: rgba(0, 0, 0, 0.6); }
        QRadioButton::indicator:checked { background: #03a9f4; border-color: #03a9f4; }
        QScrollBar:vertical { border: none; background: transparent; width: 12px; margin: 0px; }
        QScrollBar::handle:vertical { background: rgba(1, 87, 155, 0.6); min-height: 20px; border-radius: 6px; }
        QScrollBar::handle:vertical:hover { background: rgba(3, 169, 244, 0.8); }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { border: none; background: transparent; height: 12px; margin: 0px; }
        QScrollBar::handle:horizontal { background: rgba(1, 87, 155, 0.6); min-width: 20px; border-radius: 6px; }
        QScrollBar::handle:horizontal:hover { background: rgba(3, 169, 244, 0.8); }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
        QScrollArea { background: transparent; border: none; }
        QMessageBox { background-color: #01579b; color: #e1f5fe; }
        QMessageBox QLabel { color: #e1f5fe; }
    """
}

import socket
import concurrent.futures
import time

class ScanWorker(QThread):
    progress_signal = pyqtSignal(object) # Emit result or progress info
    finished_signal = pyqtSignal(list)
    error_signal = pyqtSignal(str)  # Error message signal
    
    def __init__(self, task_type, **kwargs):
        super().__init__()
        self.task_type = task_type
        self.kwargs = kwargs
        self.force_local = kwargs.get('force_local', False)  # Get user's choice
        self.scanner = None
        self._is_running = True
        self._executor = None
        self._remote_runner = None
        self._remote_job_id = None

    def run(self):
        try:
            # Set up new event loop for this thread
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self.loop = loop
            
            if self.task_type == 'port':
                remote_cfg = settings_store.get_remote_config()
                # Only use remote if: remote is configured AND user didn't force local mode
                if remote_cfg.get("enabled") and not self.force_local:
                    try:
                        self._remote_runner = RemoteRunner(remote_cfg["api_url"], remote_cfg["token"])
                        params = {
                            "targets": self.kwargs.get("targets", []),
                            "ports": self.kwargs.get("ports", ""),
                            "port_mode": self.kwargs.get("port_mode", "custom"),
                            "rate": self.kwargs.get("rate", 2000),
                            "concurrency": self.kwargs.get("concurrency", 500),
                        }
                        self._remote_job_id = self._remote_runner.submit_job("port", params)
                        results = []
                        def on_evt(evt):
                            if not isinstance(evt, dict):
                                return
                            et = evt.get("type")
                            data = evt.get("data") or {}
                            if et == "result":
                                res = {
                                    "ip": data.get("ip") or data.get("host") or "",
                                    "host": data.get("host") or data.get("ip") or "",
                                    "port": data.get("port") or 0,
                                    "status": data.get("status") or "open",
                                    "protocol": data.get("protocol") or "tcp",
                                    "banner": data.get("banner") or "",
                                    "service": data.get("service") or "",
                                    "url": data.get("url") or "",
                                    "fingerprint": data.get("fingerprint") or "",
                                    "fingerprints": data.get("fingerprints") or [],
                                }
                                results.append(res)
                                self.progress_signal.emit(res)
                            elif et == "log":
                                msg = str(data.get("msg", "")).strip()
                                if msg:
                                    pass
                            elif et == "end":
                                self.finished_signal.emit(results)
                        self._remote_runner.stream_events(self._remote_job_id, on_evt, stop_checker=lambda: not self._is_running)
                        return
                    except Exception:
                        pass
                # Use asyncio.Semaphore for concurrency control (not threading)
                concurrency = self.kwargs.get('concurrency', 500)
                # Cap at 800 for Windows stability
                if concurrency > 800: concurrency = 800
                
                # Revert to AsyncPortScanner
                self.scanner = AsyncPortScanner(
                    proxy_config=self.kwargs.get('proxy'),
                    rate_limit=self.kwargs.get('rate', 2000),
                    concurrency=concurrency,
                    timeout_ms=self.kwargs.get('timeout', 1500)
                )
                
                # Pre-resolve targets
                targets = self.scanner.parse_targets(self.kwargs.get('targets', []))
                ports = self.scanner.parse_ports(self.kwargs.get('ports', ''), self.kwargs.get('port_mode', 'custom'))
                
                self.buffer = []
                def cb(res):
                    if not self._is_running: return
                    self.buffer.append(res)
                    if len(self.buffer) >= 5:
                        self.progress_signal.emit(list(self.buffer))
                        self.buffer.clear()
                        # Small sleep to yield to GUI thread
                        QThread.msleep(5)
                
                results = loop.run_until_complete(self.scanner.run_scan(targets, ports, cb))
                
                if self.buffer:
                    self.progress_signal.emit(list(self.buffer))
                    self.buffer.clear()
                    
                if self._is_running:
                    self.finished_signal.emit(results)
                
            # Directory scan handled by DirsearchWorker externally

        except Exception as e:
            print(f"ScanWorker Error: {e}")
            import traceback
            traceback.print_exc()
            # 发送错误信号
            self.error_signal.emit(f"扫描出错: {str(e)}\n\n详细错误:\n{traceback.format_exc()}")
            self.finished_signal.emit([])
        finally:
            pass

    def stop(self):
        self._is_running = False
        if self._executor:
            self._executor.shutdown(wait=False)
        if self.scanner and hasattr(self.scanner, 'stop'):
            self.scanner.stop()
        if self._remote_runner and self._remote_job_id:
            try:
                self._remote_runner.cancel(self._remote_job_id)
            except Exception:
                pass

class UpdateWorker(QThread):
    finished_signal = pyqtSignal(str)
    
    def run(self):
        try:
            # Run updater main logic
            final_list = []
            
            # 1. Fetch 0x727
            data_727 = fingerprint_updater.fetch_json(fingerprint_updater.URL_0X727)
            if data_727:
                parsed = fingerprint_updater.parse_0x727(data_727)
                final_list.extend(parsed)
                
            # 2. Fetch EHole
            data_ehole = fingerprint_updater.fetch_json(fingerprint_updater.URL_EHOLE)
            if data_ehole:
                parsed = fingerprint_updater.parse_ehole(data_ehole)
                final_list.extend(parsed)
            
            # 3. Fetch Wappalyzer
            data_wapp = fingerprint_updater.fetch_json(fingerprint_updater.URL_WAPPALYZER)
            if data_wapp:
                parsed = fingerprint_updater.parse_wappalyzer(data_wapp)
                final_list.extend(parsed)
                
            # 4. Deduplication
            merged = {}
            for fp in final_list:
                name = fp["name"]
                if name not in merged:
                    merged[name] = fp
                else:
                    existing = merged[name]
                    existing["body"].extend(fp["body"])
                    existing["headers"].update(fp["headers"])
                    existing["favicon_hash"].extend(fp["favicon_hash"])
                    existing["path"].extend(fp["path"])
                    existing["body"] = list(set(existing["body"]))
                    existing["favicon_hash"] = list(set(existing["favicon_hash"]))
                    existing["path"] = list(set(existing["path"]))
                    
            final_output = list(merged.values())
            
            # Ensure directory exists
            os.makedirs(os.path.dirname(fingerprint_updater.OUTPUT_FILE), exist_ok=True)
            
            # Atomic write
            tmp_file = fingerprint_updater.OUTPUT_FILE + ".tmp"
            with open(tmp_file, 'w', encoding='utf-8') as f:
                json.dump(final_output, f, indent=4, ensure_ascii=False)
            os.replace(tmp_file, fingerprint_updater.OUTPUT_FILE)
                
            self.finished_signal.emit(f"Successfully updated fingerprints. Total: {len(final_output)}")
        except Exception as e:
            self.finished_signal.emit(f"Update failed: {str(e)}")

class FofaWorker(QThread):
    finished_signal = pyqtSignal(object)
    
    def __init__(self, email, key, query, size, proxy=None):
        super().__init__()
        self.email = email
        self.key = key
        self.query = query
        self.size = size
        self.proxy = proxy
        
    def run(self):
        try:
            client = fofa.FofaClient(self.email, self.key, self.proxy)
            # 预检仅用于提示，不阻断查询
            info = client.get_user_info()
            if isinstance(info, dict) and info.get("error"):
                pass
            results = client.search(self.query, size=self.size)
            self.finished_signal.emit(results)
        except Exception as e:
            self.finished_signal.emit({'error': str(e)})

class NumericTableWidgetItem(QTableWidgetItem):
    def __lt__(self, other):
        try:
            # Handle possible non-numeric text (like "unknown" or empty)
            return float(self.text()) < float(other.text())
        except ValueError:
            return super().__lt__(other)

class NoFocusDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        if option.state & QStyle.StateFlag.State_HasFocus:
            option.state &= ~QStyle.StateFlag.State_HasFocus
        super().paint(painter, option, index)

class CopyableTableWidget(QTableWidget):
    """
    A QTableWidget that supports Ctrl+C to copy selected cells/rows.
    Also supports single-click to copy entire row.
    """
    def keyPressEvent(self, event):
        if event.matches(QKeySequence.StandardKey.Copy):
            self.copy_selection()
        else:
            super().keyPressEvent(event)

    def mousePressEvent(self, event):
        # 左键单击：选中行并复制
        if event.button() == Qt.MouseButton.LeftButton:
            item = self.itemAt(event.pos())
            if item:
                # 选中该行
                row = item.row()
                self.selectRow(row)
                # 复制该行内容
                self.copy_row(row)
        super().mousePressEvent(event)

    def copy_row(self, row):
        """复制指定行的内容"""
        if row < 0 or row >= self.rowCount():
            return

        row_text = []
        for c in range(self.columnCount()):
            if self.isColumnHidden(c):
                continue
            item = self.item(row, c)
            text = item.text() if item else ""
            row_text.append(text)

        content = "\t".join(row_text)
        QApplication.clipboard().setText(content)
        # 可选：显示复制成功的提示
        # self.statusBar().showMessage(f"已复制: {content[:50]}...", 2000)

    def copy_selection(self):
        # Determine selection mode
        if self.selectionBehavior() == QTableWidget.SelectionBehavior.SelectRows:
            indexes = self.selectedIndexes()
            if not indexes: return
            rows = sorted(list(set(index.row() for index in indexes)))
            rows_data = []
            for r in rows:
                if self.isRowHidden(r): continue
                row_text = []
                for c in range(self.columnCount()):
                    if self.isColumnHidden(c): continue
                    item = self.item(r, c)
                    text = item.text() if item else ""
                    row_text.append(text)
                rows_data.append("\t".join(row_text))

            if rows_data:
                QApplication.clipboard().setText("\n".join(rows_data))
        else:
            # Cell selection (or ExtendedSelection with Items)
            indexes = self.selectedIndexes()
            if not indexes: return

            # Sort by row then column
            indexes.sort(key=lambda x: (x.row(), x.column()))

            rows_data = []
            current_row = -1
            current_row_text = []

            for index in indexes:
                r = index.row()
                c = index.column()
                if self.isRowHidden(r) or self.isColumnHidden(c): continue

                if r != current_row:
                    if current_row != -1:
                        rows_data.append("\t".join(current_row_text))
                    current_row = r
                    current_row_text = []

                item = self.item(r, c)
                text = item.text() if item else ""
                current_row_text.append(text)

            if current_row_text:
                rows_data.append("\t".join(current_row_text))

            if rows_data:
                QApplication.clipboard().setText("\n".join(rows_data))

    def contextMenuEvent(self, event):
        menu = QMenu(self)
        act_copy = menu.addAction("复制选中")
        act_copy_row = menu.addAction("复制此行")
        act = menu.exec(event.globalPos())
        if act == act_copy:
            self.copy_selection()
        elif act == act_copy_row:
            item = self.itemAt(event.pos())
            if item:
                self.copy_row(item.row())

class ColumnSelectionDialog(QDialog):
    def __init__(self, columns, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Select Columns to Export")
        self.resize(300, 400)
        
        layout = QVBoxLayout(self)
        
        # Add Scroll Area for many columns
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        
        content = QWidget()
        self.chk_layout = QVBoxLayout(content)
        
        # Select All / None
        btn_layout = QHBoxLayout()
        btn_all = QPushButton("Select All")
        btn_none = QPushButton("Select None")
        btn_all.clicked.connect(self.select_all)
        btn_none.clicked.connect(self.select_none)
        btn_layout.addWidget(btn_all)
        btn_layout.addWidget(btn_none)
        layout.addLayout(btn_layout)
        
        self.checkboxes = []
        for col in columns:
            chk = QCheckBox(col)
            chk.setChecked(True)
            self.chk_layout.addWidget(chk)
            self.checkboxes.append(chk)
            
        self.chk_layout.addStretch()
        scroll.setWidget(content)
        layout.addWidget(scroll)
        
        # Dialog buttons
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)
        
    def select_all(self):
        for chk in self.checkboxes:
            chk.setChecked(True)
            
    def select_none(self):
        for chk in self.checkboxes:
            chk.setChecked(False)
            
    def get_selected_indices(self):
        return [i for i, chk in enumerate(self.checkboxes) if chk.isChecked()]

class ModernScannerGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        try:
            print("[gui] init: start", flush=True)
        except Exception:
            pass
        self.setWindowTitle("秋水 | QiuShui 信息收集套件")
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            icon_path = os.path.join(base_dir, "assets", "icons", "qiushui.png")
            if os.path.exists(icon_path):
                self.setWindowIcon(QIcon(icon_path))
        except Exception:
            pass
        self.resize(960, 640)
        try:
            screen = QGuiApplication.primaryScreen().availableGeometry()
            self.move(int((screen.width()-self.width())/2), int((screen.height()-self.height())/2))
        except Exception:
            pass
        # Temporarily skip heavy stylesheet to debug startup
        try:
            print("[gui] init: after style", flush=True)
        except Exception:
            pass
        
        # Central Widget
        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        self.main_layout = QHBoxLayout(self.central_widget)
        self.main_layout.setContentsMargins(0, 0, 0, 0)
        self.main_layout.setSpacing(0)
        try:
            print("[gui] init: layout ready", flush=True)
        except Exception:
            pass
        
        # Sidebar
        self.sidebar = QFrame()
        self.sidebar.setObjectName("SideBar")
        self.sidebar.setFixedWidth(200)
        self.sidebar_layout = QVBoxLayout(self.sidebar)
        self.sidebar_layout.setContentsMargins(0, 20, 0, 20)
        self.sidebar_layout.setSpacing(10)
        
        # Sidebar Buttons
        self.app_settings = settings_store.load_settings()
        try:
            if not settings_store.has_config_file():
                self.status_bar.showMessage(self.tr_text("未检测到配置文件，请先在设置中配置", "No config file detected. Please configure in Settings"))
                QMessageBox.information(self, self.tr_text("提示", "Notice"), self.tr_text("未检测到 config/app.json，请在“设置→远端/API 密钥”中完成配置后再执行子域扫描与数据源查询。", "No config/app.json found. Please configure in Settings before running subdomain scan and data sources."))
        except Exception:
            pass
        self.current_language = self.app_settings.get("language", "zh")
        self.btn_port_scan = self.create_sidebar_btn(self.tr_text("端口扫描", "Port Scan"), "SP_ComputerIcon")
        self.btn_dir_scan = self.create_sidebar_btn(self.tr_text("目录扫描", "Dir Scan"), "SP_DirIcon")
        self.btn_sub_scan = self.create_sidebar_btn(self.tr_text("子域扫描", "Subdomains"), None)
        self.btn_fofa = self.create_sidebar_btn(self.tr_text("FOFA 查询", "FOFA Map"), "SP_FileDialogListView")
        self.btn_settings = self.create_sidebar_btn(self.tr_text("设置", "Settings"), "SP_FileDialogDetailedView")
        self.btn_about = self.create_sidebar_btn(self.tr_text("关于", "About"), "SP_MessageBoxInformation")
        
        self.sidebar_layout.addWidget(self.btn_port_scan)
        self.sidebar_layout.addWidget(self.btn_dir_scan)
        self.sidebar_layout.addWidget(self.btn_sub_scan)
        self.sidebar_layout.addWidget(self.btn_fofa)
        self.sidebar_layout.addStretch()
        self.sidebar_layout.addWidget(self.btn_settings)
        self.sidebar_layout.addWidget(self.btn_about)
        
        self.main_layout.addWidget(self.sidebar)
        
        # Stacked Widget (Pages)
        self.pages = QStackedWidget()
        self.main_layout.addWidget(self.pages)
        # Shadow effect disabled to avoid potential platform issues during startup
        try:
            print("[gui] init: pages container", flush=True)
        except Exception:
            pass
        
        # Pages (lazy load to improve stability)
        self.page_port = self.create_port_scan_page()
        self.page_dir = None
        self.page_fofa = None
        self.page_sub = None
        self.page_settings = None
        self.page_about = None
        self.pages.addWidget(self.page_port)
        try:
            print("[gui] init: pages added", flush=True)
        except Exception:
            pass
        
        # Status Bar
        self.status_bar = self.statusBar()
        self.status_bar.showMessage("Ready")
        
        # Connect Sidebar
        self.btn_port_scan.clicked.connect(lambda: self.pages.setCurrentWidget(self.page_port))
        def ensure_dir():
            if self.page_dir is None:
                self.page_dir = self.create_dir_scan_page()
                self.pages.addWidget(self.page_dir)
            self.pages.setCurrentWidget(self.page_dir)
        def ensure_fofa():
            if self.page_fofa is None:
                self.page_fofa = self.create_fofa_page()
                self.pages.addWidget(self.page_fofa)
            self.pages.setCurrentWidget(self.page_fofa)
        def ensure_sub():
            if self.page_sub is None:
                self.page_sub = self.create_subdomain_page()
                self.pages.addWidget(self.page_sub)
            self.pages.setCurrentWidget(self.page_sub)
        def ensure_settings():
            if self.page_settings is None:
                self.page_settings = self.create_settings_page()
                self.pages.addWidget(self.page_settings)
            self.pages.setCurrentWidget(self.page_settings)
        def ensure_about():
            if self.page_about is None:
                self.page_about = self.create_about_page()
                self.pages.addWidget(self.page_about)
            self.pages.setCurrentWidget(self.page_about)
        self.btn_dir_scan.clicked.connect(ensure_dir)
        self.btn_fofa.clicked.connect(ensure_fofa)
        self.btn_sub_scan.clicked.connect(ensure_sub)
        self.btn_settings.clicked.connect(ensure_settings)
        self.btn_about.clicked.connect(ensure_about)
        
        # Worker
        self.worker = None
        try:
            print("[gui] init: done", flush=True)
        except Exception:
            pass
        
    def create_sidebar_btn(self, text, icon_name=None):
        btn = QPushButton(text)
        btn.setCheckable(True)
        btn.setAutoExclusive(True)
        btn.setFixedHeight(50)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        if icon_name:
            icon = self.style().standardIcon(getattr(QStyle.StandardPixmap, icon_name))
            btn.setIcon(icon)
            btn.setIconSize(QSize(24, 24))
        return btn

    def create_port_scan_page(self):
        page = QWidget()
        page.setObjectName("ContentPage")
        main_layout = QVBoxLayout(page)
        main_layout.setContentsMargins(10, 10, 10, 10)
        
        # Splitter
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        main_layout.addWidget(splitter)
        
        # --- Top Section: Configuration ---
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)
        top_layout.setContentsMargins(10, 10, 10, 10)
        
        # Header
        header_layout = QHBoxLayout()
        header = QLabel(self.tr_text("端口扫描", "Port Scanning"))
        header.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        header_layout.addWidget(header)
        header_layout.addStretch()
        top_layout.addLayout(header_layout)
        
        # Input Group
        input_group = QGroupBox("Configuration")
        input_form = QVBoxLayout(input_group)
        
        # Target Row
        target_row = QHBoxLayout()
        target_row.addWidget(QLabel(self.tr_text("目标：", "Targets:")))
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("IPs, Domains, CIDR (e.g., 192.168.1.1, example.com, 10.0.0.0/24)")
        target_row.addWidget(self.target_input)
        input_form.addLayout(target_row)
        
        # Port Row
        port_row = QHBoxLayout()
        port_row.addWidget(QLabel(self.tr_text("端口：", "Ports:")))
        self.port_input = QLineEdit()
        self.port_input.setPlaceholderText("80,443,1-1000 (Leave empty for default)")
        
        self.port_mode = QComboBox()
        self.port_mode.addItems(["Custom", "Top 100", "Top 1000", "All 65535"])
        self.port_mode.currentTextChanged.connect(self.on_port_mode_change)
        
        port_row.addWidget(self.port_input)
        port_row.addWidget(self.port_mode)
        input_form.addLayout(port_row)
        
        # Options & Actions Row
        action_row = QHBoxLayout()

        self.chk_service = QCheckBox(self.tr_text("服务识别", "Service Detection"))
        self.chk_service.setChecked(True)
        self.chk_os = QCheckBox(self.tr_text("操作系统指纹", "OS Fingerprinting"))

        action_row.addWidget(self.chk_service)
        action_row.addWidget(self.chk_os)

        # Remote/Local selection
        self.port_use_remote = QCheckBox(self.tr_text("使用远程VPS", "Use Remote VPS"))
        self.port_use_remote.setChecked(True)
        self.port_use_remote.setToolTip(self.tr_text("勾选使用远程VPS扫描，取消勾选使用本地扫描", "Check to use remote VPS scan, uncheck to use local scan"))
        action_row.addWidget(self.port_use_remote)

        action_row.addStretch()
        
        # Action Buttons
        self.btn_start_port = QPushButton(self.tr_text("开始扫描", "Start Scan"))
        self.btn_start_port.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MediaPlay))
        self.btn_start_port.clicked.connect(self.start_port_scan)
        self.btn_start_port.setProperty("primary", True)
        
        self.btn_stop_port = QPushButton(self.tr_text("停止", "Stop"))
        self.btn_stop_port.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MediaStop))
        self.btn_stop_port.setEnabled(False)
        self.btn_stop_port.clicked.connect(self.stop_scan)
        self.btn_stop_port.setStyleSheet("background-color: #ff5555; border-color: #ff5555;")
        
        self.btn_clear_port = QPushButton(self.tr_text("清空", "Clear"))
        self.btn_clear_port.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogDiscardButton))
        self.btn_clear_port.clicked.connect(lambda: self.port_table.setRowCount(0))
        
        action_row.addWidget(self.btn_start_port)
        action_row.addWidget(self.btn_stop_port)
        action_row.addWidget(self.btn_clear_port)
        
        input_form.addLayout(action_row)
        top_layout.addWidget(input_group)
        try:
            from PyQt6.QtWidgets import QSizePolicy
            top_widget.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        except Exception:
            pass
        
        splitter.addWidget(top_widget)
        
        # --- Bottom Section: Results ---
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.setContentsMargins(0, 10, 0, 0)
        
        # Results Header
        res_header_layout = QHBoxLayout()
        res_header_layout.addWidget(QLabel(self.tr_text("扫描结果", "Scan Results")))
        
        # Progress Bar in header
        self.progress_bar = QProgressBar()
        try:
            self.progress_bar.setMaximumWidth(400)
            from PyQt6.QtWidgets import QSizePolicy
            self.progress_bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        except Exception:
            pass
        res_header_layout.addWidget(self.progress_bar)
        res_header_layout.addStretch()
        
        # Export Button
        export_all_btn = QPushButton(self.tr_text("导出全部", "Export All"))
        export_all_btn.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        export_all_btn.clicked.connect(lambda: self.export_results(self.port_table))
        res_header_layout.addWidget(export_all_btn)
        export_cur_btn = QPushButton(self.tr_text("导出当前目标", "Export Current"))
        export_cur_btn.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        def _exp_cur():
            w = self.port_tabs.currentWidget()
            if isinstance(w, QTableWidget):
                self.export_results(w)
            else:
                QMessageBox.warning(self, "Warning", "No table selected.")
        export_cur_btn.clicked.connect(_exp_cur)
        res_header_layout.addWidget(export_cur_btn)
        
        bottom_layout.addLayout(res_header_layout)
        
        # Tabs + Aggregate Table
        self.port_tabs = QTabWidget()
        self.port_tabs.setTabsClosable(True)
        self.port_tabs.tabCloseRequested.connect(lambda index: self.close_result_tab(index, self.port_tabs))
        self.port_target_tables = {}
        self.port_table = CopyableTableWidget()
        self.port_table.setColumnCount(6)
        self.port_table.setHorizontalHeaderLabels(["", "IP", "Port", "State", "Service", "Banner/Info"])
        self.port_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.port_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.port_table.setColumnWidth(0, 30)
        self.port_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.port_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectItems)
        self.port_table.setSelectionMode(self.port_table.SelectionMode.ExtendedSelection)
        # 移除NoFocus设置以允许选择和复制
        # self.port_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        # self.port_table.setItemDelegate(NoFocusDelegate(self.port_table))
        self.port_table.setSortingEnabled(True)
        self.port_tabs.addTab(self.port_table, self.tr_text("全部", "All"))
        bottom_layout.addWidget(self.port_tabs)
        
        # Selection Toolbar
        sel_layout = QHBoxLayout()
        btn_all = QPushButton("Select All")
        btn_none = QPushButton("Select None")
        btn_all.clicked.connect(lambda: self.set_table_selection(self.port_table, True))
        btn_none.clicked.connect(lambda: self.set_table_selection(self.port_table, False))
        
        sel_layout.addWidget(btn_all)
        sel_layout.addWidget(btn_none)
        sel_layout.addStretch()
        
        
        splitter.addWidget(bottom_widget)
        
        # Set splitter sizes (30% top, 70% bottom)
        splitter.setSizes([250, 550])
        try:
            splitter.setStretchFactor(0, 1)
            splitter.setStretchFactor(1, 4)
        except Exception:
            pass
        
        return page

    def create_subdomain_page(self):
        page = QWidget()
        page.setObjectName("ContentPage")
        main_layout = QVBoxLayout(page)
        main_layout.setContentsMargins(10, 10, 10, 10)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        main_layout.addWidget(splitter)
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)
        top_layout.setContentsMargins(10, 10, 10, 10)
        header_layout = QHBoxLayout()
        header = QLabel(self.tr_text("子域扫描", "Subdomain Scan"))
        header.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        header_layout.addWidget(header)
        header_layout.addStretch()
        top_layout.addLayout(header_layout)
        input_group = QGroupBox(self.tr_text("配置", "Configuration"))
        input_form = QVBoxLayout(input_group)
        row1 = QHBoxLayout()
        row1.addWidget(QLabel(self.tr_text("主域：", "Domain:")))
        self.sub_target = QLineEdit()
        self.sub_target.setPlaceholderText("example.com")
        row1.addWidget(self.sub_target)
        input_form.addLayout(row1)
        row2 = QHBoxLayout()
        self.sub_opt_brute = QCheckBox(self.tr_text("爆破", "Brute")); self.sub_opt_brute.setProperty("switch", True)
        self.sub_opt_brute.setChecked(True)
        self.sub_opt_brute.setToolTip(self.tr_text("使用字典进行子域暴力破解枚举", "Brute force subdomain enumeration using wordlist"))
        self.sub_opt_dns = QCheckBox(self.tr_text("DNS解析", "DNS Resolve")); self.sub_opt_dns.setProperty("switch", True)
        self.sub_opt_dns.setChecked(True)
        self.sub_opt_dns.setToolTip(self.tr_text("解析子域名的IP地址", "Resolve IP addresses for subdomains"))
        self.sub_opt_req = QCheckBox(self.tr_text("HTTP请求", "HTTP Request")); self.sub_opt_req.setProperty("switch", True)
        self.sub_opt_req.setChecked(True)
        self.sub_opt_req.setToolTip(self.tr_text("发起HTTP请求获取状态码和标题", "Make HTTP requests to get status codes and titles"))
        self.sub_opt_takeover = QCheckBox(self.tr_text("接管检测", "Takeover Check")); self.sub_opt_takeover.setProperty("switch", True)
        self.sub_opt_takeover.setChecked(False)
        self.sub_opt_takeover.setToolTip(self.tr_text("检测子域名接管漏洞", "Check for subdomain takeover vulnerabilities"))
        row2.addWidget(self.sub_opt_brute)
        row2.addWidget(self.sub_opt_dns)
        row2.addWidget(self.sub_opt_req)
        row2.addWidget(self.sub_opt_takeover)

        # Remote/Local selection
        self.sub_use_remote = QCheckBox(self.tr_text("使用远程VPS", "Use Remote VPS"))
        self.sub_use_remote.setChecked(True)
        self.sub_use_remote.setToolTip(self.tr_text("勾选使用远程VPS扫描，取消勾选使用本地扫描", "Check to use remote VPS scan, uncheck to use local scan"))
        row2.addWidget(self.sub_use_remote)

        row2.addStretch()
        input_form.addLayout(row2)
        act = QHBoxLayout()
        self.btn_sub_adv = QPushButton(self.tr_text("高级选项…", "Advanced…"))
        self.btn_sub_adv.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_FileDialogDetailedView))
        self.btn_sub_adv.clicked.connect(self.open_sub_advanced)
        act.addWidget(self.btn_sub_adv)
        self.sub_adv_summary = QLabel("")
        act.addWidget(self.sub_adv_summary)
        self.btn_start_sub = QPushButton(self.tr_text("开始", "Start"))
        self.btn_start_sub.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MediaPlay))
        self.btn_start_sub.clicked.connect(self.start_subdomain_scan)
        self.btn_start_sub.setProperty("primary", True)
        self.btn_stop_sub = QPushButton(self.tr_text("停止", "Stop"))
        self.btn_stop_sub.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MediaStop))
        self.btn_stop_sub.setEnabled(False)
        self.btn_stop_sub.clicked.connect(self.stop_scan)
        self.btn_stop_sub.setStyleSheet("background-color: #ff5555; border-color: #ff5555;")
        self.btn_clear_sub = QPushButton(self.tr_text("清空", "Clear"))
        self.btn_clear_sub.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogDiscardButton))
        self.btn_clear_sub.clicked.connect(lambda: self.sub_table.setRowCount(0))
        act.addStretch()
        act.addWidget(self.btn_start_sub)
        act.addWidget(self.btn_stop_sub)
        act.addWidget(self.btn_clear_sub)
        input_form.addLayout(act)
        top_layout.addWidget(input_group)
        try:
            from PyQt6.QtWidgets import QSizePolicy
            top_widget.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        except Exception:
            pass
        splitter.addWidget(top_widget)
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.setContentsMargins(0, 10, 0, 0)
        header2 = QHBoxLayout()
        header2.addWidget(QLabel(self.tr_text("结果", "Results")))
        self.sub_progress = QProgressBar()
        try:
            self.sub_progress.setMaximumWidth(400)
            from PyQt6.QtWidgets import QSizePolicy
            self.sub_progress.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        except Exception:
            pass
        header2.addWidget(self.sub_progress)
        header2.addStretch()
        btn_export_all = QPushButton(self.tr_text("导出全部", "Export All"))
        btn_export_all.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        btn_export_all.clicked.connect(lambda: self.export_results(self.sub_table))
        header2.addWidget(btn_export_all)
        btn_export = QPushButton(self.tr_text("导出当前目标", "Export Current"))
        btn_export.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        def _exp_cur_sub():
            w = None
            try:
                w = self.sub_tabs.currentWidget()
            except Exception:
                pass
            if isinstance(w, QTableWidget):
                self.export_results(w)
            else:
                self.export_results(self.sub_table)
        btn_export.clicked.connect(_exp_cur_sub)
        header2.addWidget(btn_export)
        bottom_layout.addLayout(header2)
        self.sub_tabs = QTabWidget()
        self.sub_tabs.setTabsClosable(True)
        self.sub_tabs.tabCloseRequested.connect(lambda index: self.close_result_tab(index, self.sub_tabs))
        self.sub_target_tables = {}
        self.sub_table = CopyableTableWidget()
        self.sub_table.setColumnCount(7)
        self.sub_table.setHorizontalHeaderLabels(["Subdomain", "Alive", "IP", "CNAME", "Status", "Title", "Source"])
        self.sub_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.sub_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.sub_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectItems)
        self.sub_table.setSelectionMode(self.sub_table.SelectionMode.ExtendedSelection)
        # 移除NoFocus设置以允许选择和复制
        # self.sub_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        # self.sub_table.setItemDelegate(NoFocusDelegate(self.sub_table))
        self.sub_table.setSortingEnabled(True)
        self.sub_tabs.addTab(self.sub_table, self.tr_text("全部", "All"))
        bottom_layout.addWidget(self.sub_tabs)
        splitter.addWidget(bottom_widget)
        splitter.setSizes([250, 550])
        try:
            splitter.setStretchFactor(0, 1)
            splitter.setStretchFactor(1, 4)
        except Exception:
            pass
        return page

    def start_subdomain_scan(self):
        raw = self.sub_target.text()
        domains = [d.strip() for d in raw.replace('\n', ',').split(',') if d.strip()]
        if not domains:
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text("请输入主域", "Please enter domain"))
            return

        # Clear any leftover state from previous scans before starting new one
        if hasattr(self, 'active_sub_workers') and self.active_sub_workers:
            print(f"[DEBUG] Clearing {len(self.active_sub_workers)} leftover sub workers from previous scan", flush=True)
            for w in list(self.active_sub_workers.values()):
                try:
                    if w.isRunning():
                        w.stop()
                        w.wait(500)
                except Exception:
                    pass
            self.active_sub_workers.clear()

        self.sub_table.setRowCount(0)
        self.btn_start_sub.setEnabled(False)
        self.btn_stop_sub.setEnabled(True)

        # 检查远程VPS配置和用户选择
        remote_cfg = settings_store.get_remote_config()
        use_remote = hasattr(self, 'sub_use_remote') and self.sub_use_remote.isChecked()

        # 验证远程配置
        if use_remote and not remote_cfg.get("enabled"):
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text("未配置远程VPS，请在设置中配置", "Remote VPS not configured, please configure in Settings"))
            self.btn_start_sub.setEnabled(True)
            self.btn_stop_sub.setEnabled(False)
            return

        # 显示扫描模式提示
        if use_remote:
            scan_mode = self.tr_text("远程VPS", "Remote VPS")
        else:
            scan_mode = self.tr_text("本地", "Local")
        print(f"[DEBUG] Subdomain scan mode: {scan_mode}", flush=True)
        self.status_bar.showMessage(self.tr_text(f"正在扫描子域... ({scan_mode})", f"Scanning subdomains... ({scan_mode})"))

        brute = self.sub_opt_brute.isChecked()
        dns = self.sub_opt_dns.isChecked()
        req = self.sub_opt_req.isChecked()
        takeover = self.sub_opt_takeover.isChecked()
        runtime_cfg = getattr(self, "sub_adv_override", None) or {}
        # 传递use_remote参数到runtime_cfg
        runtime_cfg['use_remote'] = use_remote
        if getattr(self, "sub_adv_save_default", False) and runtime_cfg:
            cfg = settings_store.load_settings()
            cfg.setdefault("subscan", {})
            try:
                cfg["subscan"].update(runtime_cfg)
            except Exception:
                pass
            settings_store.save_settings(cfg)
            self.app_settings = cfg
            self.sub_adv_save_default = False
        if not hasattr(self, 'active_sub_workers'):
            self.active_sub_workers = {}
        for d in domains:
            if d not in self.sub_target_tables:
                table = CopyableTableWidget()
                table.setColumnCount(7)
                table.setHorizontalHeaderLabels(["Subdomain", "Alive", "IP", "CNAME", "Status", "Title", "Source"])
                table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
                table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
                table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectItems)
                table.setSelectionMode(table.SelectionMode.ExtendedSelection)
                # 移除NoFocus设置以允许选择和复制
                # table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
                # table.setItemDelegate(NoFocusDelegate(table))
                table.setSortingEnabled(True)
                self.sub_target_tables[d] = table
                self.sub_tabs.addTab(table, d)
            w = SubdomainWorker(domain=d, brute=brute, dns=dns, req=req, takeover=takeover, runtime_cfg=runtime_cfg)
            def _handler(data, target=d):
                if isinstance(data, dict):
                    # 处理进度更新
                    if "_progress" in data:
                        prog = data["_progress"]
                        done = prog.get("done", 0)
                        total = prog.get("total", 100)
                        if total > 0:
                            pct = int(done * 100 / total)
                            self.sub_progress.setRange(0, total)
                            self.sub_progress.setValue(done)
                    # 处理日志消息
                    elif "_log" in data:
                        msg = data["_log"]
                        self.status_bar.showMessage(msg)
                    # 处理正常结果
                    else:
                        self.add_sub_rows(self.sub_table, [data])
                        self.add_sub_rows(self.sub_target_tables.get(target), [data])
            w.progress_signal.connect(_handler)
            w.finished_signal.connect(lambda results, target=d: self.on_sub_worker_finished(target, results))
            w.error_signal.connect(self.on_worker_error)
            self.active_sub_workers[d] = w
            w.start()

    def on_subdomain_result(self, data):
        if isinstance(data, dict):
            self.add_sub_rows(self.sub_table, [data])

    def add_sub_rows(self, table, items):
        if not items:
            return

        try:
            # 批量处理：先禁用排序，添加所有行，再重新启用排序
            table.setSortingEnabled(False)

            # 获取当前所有子域名用于去重
            existing_subs = set()
            for row in range(table.rowCount()):
                item = table.item(row, 0)
                if item:
                    existing_subs.add(item.text())

            # 批量插入新行
            new_rows = []
            for data in items:
                try:
                    if not isinstance(data, dict):
                        continue
                    if "subdomain" not in data:
                        continue

                    subdomain = str(data.get("subdomain", ""))

                    # 跳过已存在的子域
                    if subdomain in existing_subs:
                        continue

                    row = table.rowCount()
                    table.insertRow(row)

                    table.setItem(row, 0, QTableWidgetItem(subdomain))
                    table.setItem(row, 1, QTableWidgetItem(str(data.get("alive", ""))))
                    table.setItem(row, 2, QTableWidgetItem(str(data.get("ip", ""))))
                    table.setItem(row, 3, QTableWidgetItem(str(data.get("cname", ""))))
                    table.setItem(row, 4, QTableWidgetItem(str(data.get("status", ""))))
                    table.setItem(row, 5, QTableWidgetItem(str(data.get("title", ""))))
                    table.setItem(row, 6, QTableWidgetItem(str(data.get("source", ""))))

                    # 设置为不可编辑
                    for c in range(0, 7):
                        it = table.item(row, c)
                        if it:
                            it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)

                    existing_subs.add(subdomain)
                    new_rows.append(row)
                except Exception:
                    pass

            # 重新启用排序
            table.setSortingEnabled(True)

            # 更新进度显示
            if new_rows:
                current_count = table.rowCount()
                self.status_bar.showMessage(self.tr_text(f"已发现 {current_count} 个子域", f"Found {current_count} subdomains"))

        except Exception as e:
            print(f"[DEBUG] Error in add_sub_rows: {e}", flush=True)
            try:
                table.setSortingEnabled(True)
            except Exception:
                pass

    def on_subdomain_finished(self, results):
        self.btn_start_sub.setEnabled(True)
        self.btn_stop_sub.setEnabled(False)
        self.status_bar.showMessage(self.tr_text(f"子域扫描完成，共 {len(results)} 条。", f"Subdomain scan finished, {len(results)} items."))

    def tr_text(self, zh: str, en: str) -> str:
        return zh if getattr(self, 'current_language', 'zh') == 'zh' else en

    # --- Settings persistence ---
    def save_dirsearch_settings(self):
        s = self.app_settings
        s["pathscan"] = {
            "http_method": self.ds_method.currentText(),
            "follow_redirects": self.ds_redirect.isChecked(),
            "recursive": self.ds_recursive.isChecked(),
            "recursion_depth": self.ds_depth.value(),
            "include_status": self.ds_include.text().strip(),
            "exclude_status": self.ds_exclude.text().strip(),
            "delay": self.ds_delay.value(),
            "max_rate": self.ds_maxrate.value(),
            "auth_type": self.ds_auth_type.currentText(),
            "auth": self.ds_auth.text().strip(),
            "proxy": self.ds_proxy.text().strip(),
            "proxy_auth": self.ds_proxy_auth.text().strip(),
            "headers_json": self.ds_headers_json.toPlainText().strip(),
            "user_agent": self.ds_user_agent.text().strip(),
            "cookie": self.ds_cookie.text().strip(),
            "random_agents": self.ds_random_agents.isChecked()
        }
        settings_store.save_settings(s)
        QMessageBox.information(self, self.tr_text("成功", "Success"), self.tr_text("目录枚举设置已保存", "Path enumeration settings saved"))

    def save_subscan_core_settings(self):
        s = self.app_settings
        s["subscan"] = {
            "enable_brute_module": self.chk_ofa_brute.isChecked(),
            "enable_dns_resolve": self.chk_ofa_dns.isChecked(),
            "enable_http_request": self.chk_ofa_req.isChecked(),
            "enable_finder_module": self.chk_ofa_finder.isChecked(),
            "enable_altdns_module": self.chk_ofa_altdns.isChecked(),
            "enable_enrich_module": self.chk_ofa_enrich.isChecked(),
            "enable_takeover_check": self.chk_ofa_takeover.isChecked(),
            "http_request_port": self.ofa_port_combo.currentText(),
            "result_export_alive": self.chk_ofa_alive.isChecked(),
            "result_save_format": self.ofa_fmt_combo.currentText(),
            "result_save_path": self.ofa_path.text().strip() or None
        }
        settings_store.save_settings(s)
        QMessageBox.information(self, self.tr_text("成功", "Success"), self.tr_text("子域扫描设置已保存", "Subdomain settings saved"))

    def save_providers_api_settings(self):
        s = self.app_settings
        data = {}
        for k, w in getattr(self, "api_fields", {}).items():
            data[k] = w.text().strip()
        s["providers_api"] = data
        settings_store.save_settings(s)
        QMessageBox.information(self, self.tr_text("成功", "Success"), self.tr_text("数据源 API 已保存", "Providers APIs saved"))

    def save_language(self):
        s = self.app_settings
        self.current_language = 'zh' if self.lang_combo.currentIndex() == 0 else 'en'
        s["language"] = self.current_language
        settings_store.save_settings(s)
        self.retranslate_ui()

    def retranslate_ui(self):
        # Sidebar
        self.btn_port_scan.setText(self.tr_text("端口扫描", "Port Scan"))
        self.btn_dir_scan.setText(self.tr_text("目录扫描", "Dir Scan"))
        self.btn_sub_scan.setText(self.tr_text("子域扫描", "Subdomains"))
        self.btn_fofa.setText(self.tr_text("FOFA 查询", "FOFA Map"))
        self.btn_settings.setText(self.tr_text("设置", "Settings"))
        self.btn_about.setText(self.tr_text("关于", "About"))
        # Tabs first labels where applicable
        try:
            idx = self.port_tabs.indexOf(self.port_table)
            if idx != -1:
                self.port_tabs.setTabText(idx, self.tr_text("全部", "All"))
        except Exception:
            pass
        try:
            idx = self.dir_tabs.indexOf(self.dir_table)
            if idx != -1:
                self.dir_tabs.setTabText(idx, self.tr_text("全部", "All"))
        except Exception:
            pass
    
    def save_remote_settings(self):
        s = self.app_settings
        s.setdefault("remote", {})
        remote = s["remote"]

        host_in = (self.remote_host.text() or "").strip()
        if host_in.startswith("http://") or host_in.startswith("https://"):
            remote["host"] = host_in.rstrip("/")
        else:
            if ":" in host_in and not host_in.startswith("["):
                try:
                    h, p = host_in.rsplit(":", 1)
                    if p.isdigit():
                        remote["host"] = h.strip()
                        remote["port"] = int(p)
                    else:
                        remote["host"] = host_in
                except Exception:
                    remote["host"] = host_in
            else:
                remote["host"] = host_in
            remote.setdefault("scheme", "https")

        try:
            pval = int(self.remote_port.value())
            if pval > 0:
                remote["port"] = pval
        except Exception:
            pass
        remote["password"] = (self.remote_token.text() or "").strip()
        settings_store.save_settings(s)

        ok = False
        err = ""
        egress_ip = ""
        try:
            cfg = settings_store.get_remote_config()
            if not cfg.get("enabled"):
                err = self.tr_text("未配置远端", "No remote set")
            else:
                runner = RemoteRunner(cfg["api_url"], cfg.get("token", ""))
                data = runner.verify_egress()
                ok = bool((data or {}).get("ok", False))
                egress_ip = str((data or {}).get("egress_ip") or "").strip()
                if not ok:
                    err = str((data or {}).get("error") or (data or {}).get("detail") or "")
        except Exception as e:
            err = str(e)

        if ok:
            QMessageBox.information(
                self,
                self.tr_text("成功", "Success"),
                self.tr_text(
                    f"远端配置已保存，验证通过：VPS 出口 IP = {egress_ip or '-'}",
                    f"Remote saved. Verified: VPS egress IP = {egress_ip or '-'}"
                )
            )
        else:
            QMessageBox.critical(
                self,
                self.tr_text("失败", "Failed"),
                self.tr_text("远端配置已保存，但验证失败：", "Remote saved but verification failed: ") + (err or "")
            )

    def generate_vps_server_script(self):
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            server_dir = os.path.join(base_dir, "server")
            if not os.path.exists(server_dir):
                os.makedirs(server_dir, exist_ok=True)
            server_path = os.path.join(server_dir, "server.py")
            
            host = "0.0.0.0"
            try:
                port = int(self.remote_port.value())
            except Exception:
                port = 8088
            password = (self.remote_token.text() or "").strip()
            
            # 直接在代码中定义模板内容，不再依赖外部文件
            content = """import argparse
import asyncio
import json
import logging
import os
import socket
import time
import uuid
from typing import Any, AsyncGenerator, Dict, List, Optional

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vps_server.log")
_root_logger = logging.getLogger()
if not any(getattr(h, "baseFilename", None) == os.path.abspath(LOG_PATH) for h in _root_logger.handlers):
    _fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
    _fh.setLevel(logging.INFO)
    _fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    _root_logger.addHandler(_fh)

app = FastAPI(title="QiuShui VPS Backend")

APP_TOKEN = ""

JOBS: Dict[str, Dict[str, Any]] = {}


@app.middleware("http")
async def _log_http(request: Request, call_next):
    start = time.time()
    client = request.client.host if request.client else ""
    ua = request.headers.get("user-agent", "")
    x_client = request.headers.get("x-client", "")
    try:
        resp = await call_next(request)
    except Exception as e:
        ms = int((time.time() - start) * 1000)
        logging.error(f"REQ {client} {request.method} {request.url.path} 500 {ms}ms ua={ua} x-client={x_client} err={e}")
        raise
    ms = int((time.time() - start) * 1000)
    logging.info(f"REQ {client} {request.method} {request.url.path} {resp.status_code} {ms}ms ua={ua} x-client={x_client}")
    return resp


def _auth_ok(req: Request) -> bool:
    if not APP_TOKEN:
        return False
    h = req.headers.get("authorization", "").strip()
    if not h.lower().startswith("bearer "):
        return False
    token = h.split(" ", 1)[1].strip()
    return token == APP_TOKEN


def _parse_ports(ports: str, port_mode: str) -> List[int]:
    if port_mode and port_mode != "custom":
        if port_mode in ("top100", "top-100"):
            return [
                21, 22, 23, 25, 53, 80, 81, 82, 83, 84, 85, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
                587, 636, 873, 993, 995, 1080, 1099, 1433, 1521, 1723, 1883, 2049, 2375, 2376, 2483, 2484, 3000,
                3306, 3389, 3690, 4000, 4001, 4040, 4444, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 7001, 7002,
                8000, 8001, 8008, 8009, 8080, 8081, 8088, 8089, 8090, 8161, 8443, 8500, 8686, 8888, 9000, 9001,
                9042, 9090, 9200, 9300, 9418, 9999, 10000, 11211, 15672, 27017,
            ]
        if port_mode in ("common", "top20"):
            return [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3389, 3306, 6379, 8080, 8443, 9000]
    if not ports:
        return [80, 443, 22, 21, 3389, 3306, 6379, 8080]
    out: List[int] = []
    for part in str(ports).replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                start, end = int(a), int(b)
                if start > end:
                    start, end = end, start
                out.extend(list(range(max(1, start), min(65535, end) + 1)))
        else:
            if part.isdigit():
                p = int(part)
                if 1 <= p <= 65535:
                    out.append(p)
    seen = set()
    dedup = [p for p in out if not (p in seen or seen.add(p))]
    return dedup


def _load_lines(path: str) -> List[str]:
    try:
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8") as f:
            items = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        return items
    except Exception:
        return []


def _load_subdomains_wordlist() -> List[str]:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg_dir = os.path.join(base_dir, "config")
    sub_dir = os.path.join(cfg_dir, "subdomains")
    merged: List[str] = []
    if os.path.isdir(sub_dir):
        for name in sorted(os.listdir(sub_dir)):
            if name.lower().endswith(".txt"):
                merged.extend(_load_lines(os.path.join(sub_dir, name)))
    if not merged:
        merged = ["www", "admin", "dev", "test", "api", "cdn", "mail", "vpn", "static"]
    seen = set()
    return [w for w in merged if not (w in seen or seen.add(w))]


def _load_dict_wordlist(dict_name: str = "dict.txt") -> List[str]:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(base_dir, "config", "dicts", dict_name)
    wl = _load_lines(p)
    if wl:
        return wl
    p2 = os.path.join(base_dir, "config", "dicts", "dict.txt")
    wl2 = _load_lines(p2)
    return wl2 or ["/admin", "/login", "/.env"]


@app.get("/api/v1/ping")
async def ping(req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return {"ok": True, "ts": int(time.time())}


@app.get("/api/v1/verify/egress")
async def verify_egress(req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    egress_ip = ""
    errors = []

    urls = [
        "https://api.ipify.org?format=json",
        "https://ifconfig.me/ip",
        "https://api.my-ip.io/ip",
    ]

    async with httpx.AsyncClient(timeout=10.0) as client:
        for url in urls:
            try:
                r = await client.get(url)
                if r.status_code == 200:
                    if "json" in url:
                        egress_ip = str((r.json() or {}).get("ip") or "").strip()
                    else:
                        egress_ip = r.text.strip()
                    
                    if egress_ip:
                        logging.info(f"Successfully fetched egress IP {egress_ip} from {url}")
                        break
            except Exception as e:
                error_msg = f"Failed to fetch egress IP from {url}: {e}"
                logging.error(error_msg)
                errors.append(error_msg)

    client_ip = req.client.host if req.client else ""
    ua = req.headers.get("user-agent", "")
    x_client = req.headers.get("x-client", "")
    logging.info(f"JOIN client={client_ip} ua={ua} x-client={x_client} egress_ip={egress_ip or '-'}")

    return {"ok": True, "egress_ip": egress_ip, "errors": errors}


@app.post("/api/v1/jobs")
async def create_job(req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    body = await req.json()
    job_type = str(body.get("type") or "").strip()
    params = body.get("params") or {}
    job_id = str(uuid.uuid4())
    q: asyncio.Queue = asyncio.Queue()
    stop_evt = asyncio.Event()
    JOBS[job_id] = {"queue": q, "stop": stop_evt, "type": job_type, "created_at": time.time()}

    async def _runner():
        try:
            if job_type == "port":
                await _run_port_job(job_id, params)
            elif job_type == "paths":
                await _run_paths_job(job_id, params)
            elif job_type == "subdomains":
                await _run_subdomains_job(job_id, params)
            else:
                await q.put({"type": "log", "data": {"level": "ERROR", "msg": f"unknown job type: {job_type}"}})
                await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})
        except Exception as e:
            await q.put({"type": "log", "data": {"level": "ERROR", "msg": f"job error: {e}"}})
            await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})

    asyncio.create_task(_runner())
    return {"job_id": job_id}


@app.post("/api/v1/jobs/{job_id}/cancel")
async def cancel_job(job_id: str, req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    job = JOBS.get(job_id)
    if not job:
        return {"ok": True}
    try:
        job["stop"].set()
    except Exception:
        pass
    return {"ok": True}


@app.get("/api/v1/jobs/{job_id}/events")
async def job_events(job_id: str, req: Request):
    if not _auth_ok(req):
        raise HTTPException(status_code=401, detail="Unauthorized")
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    q: asyncio.Queue = job["queue"]
    stop_evt: asyncio.Event = job["stop"]

    client_ip = req.client.host if req.client else ""
    ua = req.headers.get("user-agent", "")
    x_client = req.headers.get("x-client", "")
    logging.info(f"SSE_OPEN client={client_ip} job_id={job_id} ua={ua} x-client={x_client}")

    async def _gen() -> AsyncGenerator[bytes, None]:
        try:
            while True:
                if stop_evt.is_set() and q.empty():
                    payload = {"type": "end", "data": {"status": "cancelled", "artifact_urls": []}}
                    yield ("data: " + json.dumps(payload, ensure_ascii=False) + "\\n\\n").encode("utf-8")
                    break
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield b": keep-alive\\n\\n"
                    continue
                yield ("data: " + json.dumps(evt, ensure_ascii=False) + "\\n\\n").encode("utf-8")
                if isinstance(evt, dict) and evt.get("type") == "end":
                    break
        finally:
            logging.info(f"SSE_CLOSE client={client_ip} job_id={job_id}")

    return StreamingResponse(_gen(), media_type="text/event-stream")


async def _run_port_job(job_id: str, params: Dict[str, Any]):
    q: asyncio.Queue = JOBS[job_id]["queue"]
    stop_evt: asyncio.Event = JOBS[job_id]["stop"]
    targets = params.get("targets") or []
    ports = _parse_ports(str(params.get("ports") or ""), str(params.get("port_mode") or "custom"))
    concurrency = int(params.get("concurrency") or 500)
    concurrency = max(1, min(concurrency, 2000))

    sem = asyncio.Semaphore(concurrency)

    # 常见端口映射
    COMMON_PORTS_MAP = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
        110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
        445: "smb", 1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
        5432: "postgresql", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
        27017: "mongodb"
    }

    async def _identify_service(host: str, port: int, reader, writer):
        # 识别服务类型
        try:
            # 尝试读取 banner
            try:
                data = await asyncio.wait_for(reader.read(1024), timeout=0.5)
                banner = data.decode('utf-8', 'ignore').strip() if data else ''
            except:
                banner = ''

            service = 'unknown'
            info = ''

            # 基于 banner 的快速识别
            if banner:
                b_lower = banner.lower()
                if 'ssh' in b_lower or 'openssh' in b_lower:
                    service = 'ssh'
                    info = banner[:50]
                elif 'ftp' in b_lower or '220' in banner:
                    service = 'ftp'
                    info = banner[:50]
                elif 'smtp' in b_lower or 'mail' in b_lower:
                    service = 'smtp'
                    info = banner[:50]
                elif 'http' in b_lower:
                    service = 'http'
                    info = banner[:50]
                elif b_lower.startswith('mysql'):
                    service = 'mysql'
                    info = banner[:50]

            # 基于 HTTP 探测
            if service == 'unknown' and port in [80, 443, 8080, 8443, 8000, 8888]:
                try:
                    writer.write(b'GET / HTTP/1.0\\r\\n\\r\\n')
                    await writer.drain()
                    response = await asyncio.wait_for(reader.read(1024), timeout=1.0)
                    resp_str = response.decode('utf-8', 'ignore')
                    if 'HTTP/' in resp_str or 'html' in resp_str.lower():
                        service = 'https' if port in [443, 8443] else 'http'
                        # 提取服务器信息
                        for line in resp_str.split('\\r\\n'):
                            if 'Server:' in line:
                                info = line.split(':', 1)[1].strip()[:50]
                                break
                        if not info:
                            info = 'HTTP Server'
                except:
                    pass

            # 基于端口猜测
            if service == 'unknown':
                service = COMMON_PORTS_MAP.get(port, 'unknown')
                if service != 'unknown':
                    info = f'Guessed by port {port}'

            return service, info
        except Exception as e:
            return 'unknown', ''

    async def _check(host: str, port: int):
        async with sem:
            if stop_evt.is_set():
                return
            try:
                fut = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(fut, timeout=1.5)

                service, info = await _identify_service(host, port, reader, writer)

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

                await q.put({
                    "type": "result",
                    "data": {
                        "host": host,
                        "ip": host,
                        "port": port,
                        "status": "open",
                        "service": service,
                        "fingerprint": info
                    }
                })
            except Exception:
                return

    await q.put({"type": "log", "data": {"level": "INFO", "msg": f"port job started: {len(targets)} targets, {len(ports)} ports"}})
    tasks: List[asyncio.Task] = []
    for t in targets:
        host = str(t).strip()
        if not host:
            continue
        for p in ports:
            if stop_evt.is_set():
                break
            tasks.append(asyncio.create_task(_check(host, p)))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})


async def _run_paths_job(job_id: str, params: Dict[str, Any]):
    q: asyncio.Queue = JOBS[job_id]["queue"]
    stop_evt: asyncio.Event = JOBS[job_id]["stop"]
    url = str(params.get("url") or "").strip().rstrip("/")
    if not url:
        await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})
        return
    threads = int(params.get("threads") or 30)
    threads = max(1, min(threads, 500))
    timeout = float(params.get("timeout") or 10)
    headers = params.get("headers") or {}
    exts = params.get("extensions") or []

    wordlist_text = str(params.get("wordlist_text") or "").strip()
    dict_name = str(params.get("wordlist_name") or "dict.txt").strip()
    if wordlist_text:
        paths = [line.strip() for line in wordlist_text.splitlines() if line.strip() and not line.strip().startswith("#")]
    else:
        paths = _load_dict_wordlist(dict_name)
    if not paths:
        paths = _load_dict_wordlist("dict.txt")

    if exts:
        expanded = []
        for p in paths:
            expanded.append(p)
            for e in exts:
                e2 = str(e).strip().lstrip(".")
                if not e2:
                    continue
                if "." in p.split("/")[-1]:
                    continue
                expanded.append(p.rstrip("/") + "." + e2)
        paths = expanded

    sem = asyncio.Semaphore(threads)
    done = 0
    total = len(paths)

    async def _fetch(client: httpx.AsyncClient, p: str):
        nonlocal done
        async with sem:
            if stop_evt.is_set():
                return
            full = url + (p if p.startswith("/") else "/" + p)
            status = 0
            length = 0
            redirect = ""
            title = ""
            try:
                r = await client.get(full, follow_redirects=False)
                status = int(r.status_code)
                redirect = str(r.headers.get("location") or "")
                body = r.content or b""
                length = len(body)
                try:
                    txt = body.decode("utf-8", errors="ignore")
                    lo = txt.lower()
                    if "<title" in lo:
                        a = lo.find("<title")
                        b = lo.find("</title>", a)
                        if b != -1:
                            seg = txt[a:b]
                            gt = seg.find(">")
                            if gt != -1:
                                title = seg[gt + 1 :].strip()
                except Exception:
                    title = ""
            except Exception:
                pass
            done += 1
            if status:
                await q.put({"type": "result", "data": {"url": full, "status": status, "length": length, "redirect": redirect, "fingerprint": title}})
            if total:
                pct = int(done * 100 / total)
                if done % 20 == 0 or done == total:
                    await q.put({"type": "progress", "data": {"pct": pct}})

    await q.put({"type": "log", "data": {"level": "INFO", "msg": f"paths job started: {url} ({len(paths)})"}})
    async with httpx.AsyncClient(timeout=timeout, headers=headers) as client:
        tasks = [asyncio.create_task(_fetch(client, p)) for p in paths]
        await asyncio.gather(*tasks, return_exceptions=True)
    await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})


async def _run_subdomains_job(job_id: str, params: Dict[str, Any]):
    q: asyncio.Queue = JOBS[job_id]["queue"]
    stop_evt: asyncio.Event = JOBS[job_id]["stop"]
    domain = str(params.get("domain") or "").strip().strip(".")
    if not domain:
        await q.put({"type": "end", "data": {"status": "failed", "artifact_urls": []}})
        return

    brute = params.get("brute")
    if brute is False:
        await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})
        return

    words = _load_subdomains_wordlist()
    await q.put({"type": "log", "data": {"level": "INFO", "msg": f"subdomains job started: {domain} ({len(words)})"}})

    req_enabled = params.get("req")
    dns_enabled = params.get("dns")
    if req_enabled is None:
        req_enabled = True
    if dns_enabled is None:
        dns_enabled = True

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        for w in words:
            if stop_evt.is_set():
                break
            sub = f"{w}.{domain}"
            ip = ""
            alive = ""
            status = ""
            title = ""
            if dns_enabled:
                try:
                    ip = socket.gethostbyname(sub)
                except Exception:
                    ip = ""
            if req_enabled:
                try:
                    r = await client.get(f"http://{sub}", headers={"User-Agent": "QiuShui-VPS"})
                    alive = "yes"
                    status = str(r.status_code)
                    try:
                        txt = (r.text or "")
                        lo = txt.lower()
                        if "<title" in lo:
                            a = lo.find("<title")
                            b = lo.find("</title>", a)
                            if b != -1:
                                seg = txt[a:b]
                                gt = seg.find(">")
                                if gt != -1:
                                    title = seg[gt + 1 :].strip()
                    except Exception:
                        title = ""
                except Exception:
                    alive = ""
            await q.put(
                {
                    "type": "result",
                    "data": {
                        "subdomain": sub,
                        "alive": alive,
                        "ip": ip,
                        "cname": "",
                        "status": status,
                        "title": title,
                        "source": "brute",
                    },
                }
            )
    await q.put({"type": "end", "data": {"status": "ok", "artifact_urls": []}})


def main():
    global APP_TOKEN
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=os.getenv("APP_HOST", "0.0.0.0"))
    parser.add_argument("--port", default=os.getenv("APP_PORT", "8088"))
    parser.add_argument("token", nargs="?", default=os.getenv("APP_TOKEN", ""))
    args = parser.parse_args()
    if not args.token:
        logging.error("APP_TOKEN is required. Pass it as: python3 server.py <token>  (or set APP_TOKEN env)")
        raise SystemExit(2)
    APP_TOKEN = args.token
    try:
        port = int(str(args.port))
    except Exception:
        port = 8088
    uvicorn.run(app, host=str(args.host), port=port, reload=False)


if __name__ == "__main__":
    main()
"""
            import re
            host_lit = json.dumps(host, ensure_ascii=False)
            pw_lit = json.dumps(password, ensure_ascii=False)
            content = re.sub(
                r'parser\.add_argument\("--host",\s*default=os\.getenv\("APP_HOST",\s*".*?"\)\)',
                f'parser.add_argument("--host", default=os.getenv("APP_HOST", {host_lit}))',
                content,
            )
            content = re.sub(
                r'parser\.add_argument\("--port",\s*default=os\.getenv\("APP_PORT",\s*".*?"\)\)',
                f'parser.add_argument("--port", default=os.getenv("APP_PORT", "{port}"))',
                content,
            )
            # 同时也修改异常回退时的端口
            content = re.sub(
                r'port\s*=\s*8088',
                f'port = {port}',
                content,
            )
            
            with open(server_path, "w", encoding="utf-8") as f:
                f.write(content)
            QMessageBox.information(self, self.tr_text("成功", "Success"), self.tr_text(f"已生成 {server_path}（完整后端）", f"{server_path} generated (full backend)"))
        except Exception as e:
            QMessageBox.critical(self, self.tr_text("失败", "Failed"), self.tr_text("生成失败：", "Generate failed: ") + str(e))

    def _cleanup_pycache(self):
        try:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            for dirpath, dirnames, filenames in os.walk(base_dir):
                if "__pycache__" in dirnames:
                    p = os.path.join(dirpath, "__pycache__")
                    try:
                        shutil.rmtree(p, ignore_errors=True)
                    except Exception:
                        pass
                    try:
                        dirnames.remove("__pycache__")
                    except Exception:
                        pass
        except Exception:
            pass

    def closeEvent(self, event):
        try:
            self._cleanup_pycache()
        except Exception:
            pass
        try:
            event.accept()
        except Exception:
            pass
        try:
            QApplication.instance().quit()
        except Exception:
            pass

    def create_dir_scan_page(self):
        page = QWidget()
        page.setObjectName("ContentPage")
        main_layout = QVBoxLayout(page)
        main_layout.setContentsMargins(10, 10, 10, 10)
        
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        main_layout.addWidget(splitter)
        main_layout.addWidget(splitter)
        
        # --- Top Section ---
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)
        top_layout.setContentsMargins(10, 10, 10, 10)
        try:
            from PyQt6.QtWidgets import QSizePolicy
            top_widget.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        except Exception:
            pass
        
        # Header
        header_layout = QHBoxLayout()
        header = QLabel(self.tr_text("目录扫描", "Directory Enumeration"))
        header.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        header_layout.addWidget(header)
        header_layout.addStretch()
        top_layout.addLayout(header_layout)
        
        # Input Group
        input_group = QGroupBox("Configuration")
        input_form = QVBoxLayout(input_group)
        
        # URL Row
        url_row = QHBoxLayout()
        url_row.addWidget(QLabel(self.tr_text("目标 URL：", "Target URL:")))
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("http://example.com")
        url_row.addWidget(self.url_input)
        input_form.addLayout(url_row)
        
        # Wordlist Row
        wl_row = QHBoxLayout()
        wl_row.addWidget(QLabel(self.tr_text("字典：", "Wordlist:")))
        self.wl_path = QLineEdit()
        
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        dicts_dir = os.path.join(base_dir, 'config', 'dicts')
        default_wl = os.path.join(dicts_dir, 'dict.txt')
        self.wl_path.setText(default_wl)
        # Preset selector
        self.wl_preset = QComboBox()
        presets = []
        try:
            import glob
            for p in glob.glob(os.path.join(dicts_dir, '*.txt')):
                name = os.path.basename(p)
                presets.append((name, p))
        except Exception:
            pass
        if presets:
            for name, p in presets:
                self.wl_preset.addItem(name, p)
            try:
                self.wl_preset.currentIndexChanged.connect(lambda _: self.wl_path.setText(self.wl_preset.currentData()))
            except Exception:
                pass
        
        btn_browse = QPushButton(self.tr_text("浏览", "Browse"))
        btn_browse.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogOpenButton))
        btn_browse.clicked.connect(self.browse_wordlist)
        
        if presets:
            wl_row.addWidget(self.wl_preset)
        wl_row.addWidget(self.wl_path)
        wl_row.addWidget(btn_browse)
        input_form.addLayout(wl_row)
        
        # Extensions Row
        ext_row = QHBoxLayout()
        ext_row.addWidget(QLabel(self.tr_text("扩展名：", "Extensions:")))
        self.ext_input = QLineEdit()
        self.ext_input.setPlaceholderText("php,html,jsp,asp (comma separated)")
        self.ext_input.setText("php,html,txt,zip")
        ext_row.addWidget(self.ext_input)
        input_form.addLayout(ext_row)
        
        # Advanced Options (inline)
        ds_cfg = self.app_settings.get("pathscan", {})
        adv_group = QGroupBox(self.tr_text("高级选项", "Advanced Options"))
        adv_layout = QHBoxLayout(adv_group)
        col_left = QVBoxLayout()
        col_right = QVBoxLayout()
        # Request
        rowm = QHBoxLayout()
        rowm.addWidget(QLabel(self.tr_text("HTTP 方法：", "HTTP Method:")))
        self.dir_http_method = QComboBox()
        self.dir_http_method.addItems(["GET","HEAD","POST","PUT","DELETE","OPTIONS"])
        self.dir_http_method.setCurrentText(ds_cfg.get("http_method","GET"))
        rowm.addWidget(self.dir_http_method)
        col_left.addLayout(rowm)
        self.dir_follow_redirects = QCheckBox(self.tr_text("跟随重定向", "Follow Redirects"))
        self.dir_follow_redirects.setChecked(bool(ds_cfg.get("follow_redirects", False)))
        col_left.addWidget(self.dir_follow_redirects)
        # Recursion
        self.dir_recursive = QCheckBox(self.tr_text("递归扫描", "Recursive"))
        self.dir_recursive.setChecked(bool(ds_cfg.get("recursive", False)))
        col_left.addWidget(self.dir_recursive)
        rowd = QHBoxLayout()
        rowd.addWidget(QLabel(self.tr_text("递归深度：", "Depth:")))
        self.dir_depth = QSpinBox(); self.dir_depth.setRange(0,10); self.dir_depth.setValue(int(ds_cfg.get("recursion_depth",1)))
        rowd.addWidget(self.dir_depth)
        col_left.addLayout(rowd)
        # Filters
        col_left.addWidget(QLabel(self.tr_text("仅包含状态码(逗号)：", "Include Status Codes (comma):")))
        self.dir_include_status = QLineEdit(ds_cfg.get("include_status","")); col_left.addWidget(self.dir_include_status)
        col_left.addWidget(QLabel(self.tr_text("排除状态码(逗号)：", "Exclude Status Codes (comma):")))
        self.dir_exclude_status = QLineEdit(ds_cfg.get("exclude_status","")); col_left.addWidget(self.dir_exclude_status)
        # Connection
        rowrate = QHBoxLayout()
        rowrate.addWidget(QLabel(self.tr_text("最大速率(请求/秒)：", "Max Rate (req/s):")))
        self.dir_maxrate = QSpinBox(); self.dir_maxrate.setRange(0,10000); self.dir_maxrate.setValue(int(ds_cfg.get("max_rate",0))); rowrate.addWidget(self.dir_maxrate)
        rowrate.addWidget(QLabel(self.tr_text("延迟(秒)：", "Delay (s):")))
        self.dir_delay = QDoubleSpinBox(); self.dir_delay.setRange(0,10); self.dir_delay.setSingleStep(0.1); self.dir_delay.setValue(float(ds_cfg.get("delay",0.0))); rowrate.addWidget(self.dir_delay)
        col_left.addLayout(rowrate)
        # Proxy & Auth
        rowproxy = QHBoxLayout()
        rowproxy.addWidget(QLabel(self.tr_text("代理：", "Proxy:")))
        self.dir_proxy = QLineEdit(ds_cfg.get("proxy","")); rowproxy.addWidget(self.dir_proxy)
        col_right.addLayout(rowproxy)
        rowproauth = QHBoxLayout()
        rowproauth.addWidget(QLabel(self.tr_text("代理认证(user:pass)：", "Proxy Auth (user:pass):")))
        self.dir_proxy_auth = QLineEdit(ds_cfg.get("proxy_auth","")); self.dir_proxy_auth.setEchoMode(QLineEdit.EchoMode.Password); rowproauth.addWidget(self.dir_proxy_auth)
        col_right.addLayout(rowproauth)
        rowatype = QHBoxLayout()
        rowatype.addWidget(QLabel(self.tr_text("认证类型：", "Auth Type:")))
        self.dir_auth_type = QComboBox(); self.dir_auth_type.addItems(["basic","digest","ntlm","bearer"]); self.dir_auth_type.setCurrentText(ds_cfg.get("auth_type","basic"))
        rowatype.addWidget(self.dir_auth_type); col_right.addLayout(rowatype)
        rowacred = QHBoxLayout()
        rowacred.addWidget(QLabel(self.tr_text("认证凭据(user:pass/token)：", "Auth Credential (user:pass/token):")))
        self.dir_auth = QLineEdit(ds_cfg.get("auth","")); self.dir_auth.setEchoMode(QLineEdit.EchoMode.Password); rowacred.addWidget(self.dir_auth)
        col_right.addLayout(rowacred)
        # UA & Cookie
        rowua = QHBoxLayout()
        rowua.addWidget(QLabel("User-Agent:")); self.dir_user_agent = QLineEdit(ds_cfg.get("user_agent","")); rowua.addWidget(self.dir_user_agent)
        col_right.addLayout(rowua)
        rowck = QHBoxLayout()
        rowck.addWidget(QLabel("Cookie:")); self.dir_cookie = QLineEdit(ds_cfg.get("cookie","")); rowck.addWidget(self.dir_cookie)
        col_right.addLayout(rowck)
        self.dir_random_agents = QCheckBox(self.tr_text("随机UA", "Random UA")); self.dir_random_agents.setChecked(bool(ds_cfg.get("random_agents", False))); col_right.addWidget(self.dir_random_agents)
        # Headers JSON
        col_right.addWidget(QLabel(self.tr_text("请求头(JSON)：", "Headers (JSON):")))
        self.dir_headers_json = QPlainTextEdit(); self.dir_headers_json.setPlainText(ds_cfg.get("headers_json","")); self.dir_headers_json.setFixedHeight(100)
        col_right.addWidget(self.dir_headers_json)
        adv_layout.addLayout(col_left); adv_layout.addLayout(col_right)
        input_form.addWidget(adv_group)
        adv_group.setVisible(False)
        
        # Action Row
        action_row = QHBoxLayout()
        
        self.btn_dir_adv = QPushButton(self.tr_text("高级选项…", "Advanced…"))
        self.btn_dir_adv.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_FileDialogDetailedView))
        self.btn_dir_adv.clicked.connect(self.open_dir_advanced)
        action_row.addWidget(self.btn_dir_adv)
        self.dir_adv_summary = QLabel("")
        action_row.addWidget(self.dir_adv_summary)

        # Remote/Local selection
        self.dir_use_remote = QCheckBox(self.tr_text("使用远程VPS", "Use Remote VPS"))
        self.dir_use_remote.setChecked(True)
        self.dir_use_remote.setToolTip(self.tr_text("勾选使用远程VPS扫描，取消勾选使用本地扫描", "Check to use remote VPS scan, uncheck to use local scan"))
        action_row.addWidget(self.dir_use_remote)

        self.btn_start_dir = QPushButton(self.tr_text("开始枚举", "Start Enum"))
        self.btn_start_dir.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MediaPlay))
        self.btn_start_dir.clicked.connect(self.start_dir_scan)
        self.btn_start_dir.setProperty("primary", True)
        
        self.btn_stop_dir = QPushButton(self.tr_text("停止", "Stop"))
        self.btn_stop_dir.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_MediaStop))
        self.btn_stop_dir.setEnabled(False)
        self.btn_stop_dir.clicked.connect(self.stop_scan)
        self.btn_stop_dir.setStyleSheet("background-color: #ff5555; border-color: #ff5555;")
        
        self.btn_clear_dir = QPushButton(self.tr_text("清空", "Clear"))
        self.btn_clear_dir.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogDiscardButton))
        self.btn_clear_dir.clicked.connect(lambda: self.dir_table.setRowCount(0))
        
        action_row.addStretch()
        action_row.addWidget(self.btn_start_dir)
        action_row.addWidget(self.btn_stop_dir)
        action_row.addWidget(self.btn_clear_dir)
        
        input_form.addLayout(action_row)
        top_layout.addWidget(input_group)
        top_layout.addStretch()
        
        splitter.addWidget(top_widget)
        
        # --- Bottom Section ---
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.setContentsMargins(0, 10, 0, 0)
        
        # Results Header
        res_header_layout = QHBoxLayout()
        res_header_layout.addWidget(QLabel(self.tr_text("结果", "Results")))
        
        chip_style = """
        QToolButton {
            background-color: #394b59; color: #e1f5fe; border: 1px solid #5c7080; 
            border-radius: 12px; padding: 4px 10px;
        }
        QToolButton:checked {
            background-color: #2bb673; border-color: #2bb673; color: #0b0c15;
        }
        """
        self.chip_2xx = QToolButton(); self.chip_2xx.setText("2xx"); self.chip_2xx.setCheckable(True); self.chip_2xx.setChecked(True); self.chip_2xx.setStyleSheet(chip_style); self.chip_2xx.toggled.connect(self.apply_dir_filter)
        self.chip_3xx = QToolButton(); self.chip_3xx.setText("3xx"); self.chip_3xx.setCheckable(True); self.chip_3xx.setChecked(True); self.chip_3xx.setStyleSheet(chip_style); self.chip_3xx.toggled.connect(self.apply_dir_filter)
        self.chip_4xx = QToolButton(); self.chip_4xx.setText("4xx"); self.chip_4xx.setCheckable(True); self.chip_4xx.setChecked(True); self.chip_4xx.setStyleSheet(chip_style); self.chip_4xx.toggled.connect(self.apply_dir_filter)
        self.chip_5xx = QToolButton(); self.chip_5xx.setText("5xx"); self.chip_5xx.setCheckable(True); self.chip_5xx.setChecked(True); self.chip_5xx.setStyleSheet(chip_style); self.chip_5xx.toggled.connect(self.apply_dir_filter)
        res_header_layout.addWidget(self.chip_2xx)
        res_header_layout.addWidget(self.chip_3xx)
        res_header_layout.addWidget(self.chip_4xx)
        res_header_layout.addWidget(self.chip_5xx)
        
        self.dir_progress = QProgressBar()
        self.dir_progress.setFixedWidth(300)
        res_header_layout.addWidget(self.dir_progress)
        res_header_layout.addStretch()
        
        export_all_btn = QPushButton(self.tr_text("导出全部", "Export All"))
        export_all_btn.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        export_all_btn.clicked.connect(lambda: self.export_results(self.dir_table))
        res_header_layout.addWidget(export_all_btn)
        export_cur_btn = QPushButton(self.tr_text("导出当前目标", "Export Current"))
        export_cur_btn.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        def _exp_cur_dir():
            w = self.dir_tabs.currentWidget()
            if isinstance(w, QTableWidget):
                self.export_results(w)
            else:
                QMessageBox.warning(self, "Warning", "No table selected.")
        export_cur_btn.clicked.connect(_exp_cur_dir)
        res_header_layout.addWidget(export_cur_btn)
        
        bottom_layout.addLayout(res_header_layout)

        # Tabs + Aggregate Table
        self.dir_tabs = QTabWidget()
        self.dir_tabs.setTabsClosable(True)
        self.dir_tabs.tabCloseRequested.connect(lambda index: self.close_result_tab(index, self.dir_tabs))
        self.dir_target_tables = {}
        self.dir_table = CopyableTableWidget()
        self.dir_table.setColumnCount(4)
        self.dir_table.setHorizontalHeaderLabels(["", "URL", "Status", "Size"])
        self.dir_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.dir_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.dir_table.setColumnWidth(0, 30)
        self.dir_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dir_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectItems)
        self.dir_table.setSelectionMode(self.dir_table.SelectionMode.ExtendedSelection)
        # 移除NoFocus设置以允许选择和复制
        # self.dir_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        # self.dir_table.setItemDelegate(NoFocusDelegate(self.dir_table))
        self.dir_table.setSortingEnabled(True)
        self.dir_tabs.addTab(self.dir_table, self.tr_text("全部", "All"))
        bottom_layout.addWidget(self.dir_tabs)
        
        # Selection Toolbar
        sel_layout = QHBoxLayout()
        btn_all = QPushButton("Select All")
        btn_none = QPushButton("Select None")
        btn_all.clicked.connect(lambda: self.set_table_selection(self.dir_table, True))
        btn_none.clicked.connect(lambda: self.set_table_selection(self.dir_table, False))
        sel_layout.addWidget(btn_all)
        sel_layout.addWidget(btn_none)
        sel_layout.addStretch()
        bottom_layout.addLayout(sel_layout)
        
        splitter.addWidget(bottom_widget)
        splitter.setSizes([300, 500])
        try:
            splitter.setStretchFactor(0, 1)
            splitter.setStretchFactor(1, 4)
        except Exception:
            pass
        return page


        return page

    def create_fofa_page(self):
        page = QWidget()
        page.setObjectName("ContentPage")
        main_layout = QVBoxLayout(page)
        main_layout.setContentsMargins(10, 10, 10, 10)
        
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        main_layout.addWidget(splitter)
        
        # --- Top Section ---
        top_widget = QWidget()
        top_layout = QVBoxLayout(top_widget)
        top_layout.setContentsMargins(10, 10, 10, 10)
        
        # Header
        header_layout = QHBoxLayout()
        header = QLabel(self.tr_text("FOFA 查询", "FOFA Mapping"))
        header.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        header_layout.addWidget(header)
        header_layout.addStretch()
        
        # Settings Shortcut
        btn_settings = QPushButton(self.tr_text("配置 API 密钥", "Configure API Key"))
        btn_settings.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_FileDialogDetailedView))
        btn_settings.clicked.connect(self.show_fofa_settings)
        header_layout.addWidget(btn_settings)
        
        top_layout.addLayout(header_layout)
        
        # Search Group
        search_group = QGroupBox(self.tr_text("搜索", "Search"))
        search_form = QVBoxLayout(search_group)
        
        # Query Row
        query_row = QHBoxLayout()
        query_row.addWidget(QLabel(self.tr_text("查询语句：", "Query:")))
        self.fofa_query = QLineEdit()
        self.fofa_query.setPlaceholderText('app="Apache" && country="CN"')
        query_row.addWidget(self.fofa_query)
        search_form.addLayout(query_row)
        
        # Size & Action Row
        size_row = QHBoxLayout()
        size_row.addWidget(QLabel(self.tr_text("结果数量：", "Size:")))
        self.fofa_size = QSpinBox()
        self.fofa_size.setRange(1, 10000)
        self.fofa_size.setValue(100)
        size_row.addWidget(self.fofa_size)
        
        size_row.addStretch()
        
        self.btn_fofa_search = QPushButton(self.tr_text("搜索", "Search"))
        self.btn_fofa_search.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ArrowRight))
        self.btn_fofa_search.clicked.connect(self.start_fofa_search)
        
        self.btn_fofa_clear = QPushButton(self.tr_text("清空", "Clear"))
        self.btn_fofa_clear.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogDiscardButton))
        self.btn_fofa_clear.clicked.connect(lambda: self.fofa_table.setRowCount(0))
        
        size_row.addWidget(self.btn_fofa_search)
        size_row.addWidget(self.btn_fofa_clear)
        
        search_form.addLayout(size_row)
        top_layout.addWidget(search_group)
        
        # Filter Group (Integrated in Top)
        filter_group = QGroupBox(self.tr_text("筛选", "Filter Results"))
        filter_layout = QHBoxLayout(filter_group)
        
        self.fofa_filter_col = QComboBox()
        self.fofa_filter_col.addItems(["All", "IP", "Port", "Protocol", "Host", "Title", "Server", "Product", "ASN", "Org"])
        
        self.fofa_filter_val = QLineEdit()
        self.fofa_filter_val.setPlaceholderText("Filter text...")
        self.fofa_filter_val.textChanged.connect(self.apply_fofa_filter)
        self.fofa_filter_col.currentIndexChanged.connect(self.apply_fofa_filter)
        
        filter_layout.addWidget(QLabel(self.tr_text("列：", "Column:")))
        filter_layout.addWidget(self.fofa_filter_col)
        filter_layout.addWidget(QLabel(self.tr_text("包含：", "Contains:")))
        filter_layout.addWidget(self.fofa_filter_val)
        
        top_layout.addWidget(filter_group)
        try:
            from PyQt6.QtWidgets import QSizePolicy
            top_widget.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        except Exception:
            pass
        
        splitter.addWidget(top_widget)
        
        # --- Bottom Section ---
        bottom_widget = QWidget()
        bottom_layout = QVBoxLayout(bottom_widget)
        bottom_layout.setContentsMargins(0, 10, 0, 0)
        
        # Results Header
        res_header = QHBoxLayout()
        res_header.addWidget(QLabel(self.tr_text("结果", "Results")))
        res_header.addStretch()
        self.btn_fofa_export = QPushButton(self.tr_text("导出 CSV", "Export CSV"))
        self.btn_fofa_export.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        self.btn_fofa_export.clicked.connect(lambda: self.export_results(self.fofa_table))
        res_header.addWidget(self.btn_fofa_export)
        
        bottom_layout.addLayout(res_header)
        
        # Table
        self.fofa_table = CopyableTableWidget()
        self.fofa_table.setColumnCount(9)
        self.fofa_table.setHorizontalHeaderLabels(["IP", "Port", "Protocol", "Host", "Title", "Server", "Product/Fingerprint", "ASN", "Org"])
        self.fofa_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.fofa_table.horizontalHeader().setStretchLastSection(True)
        self.fofa_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.fofa_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectItems)
        self.fofa_table.setSelectionMode(self.fofa_table.SelectionMode.ExtendedSelection)
        # 移除NoFocus设置以允许选择和复制
        # self.fofa_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        # self.fofa_table.setItemDelegate(NoFocusDelegate(self.fofa_table))
        bottom_layout.addWidget(self.fofa_table)
        
        splitter.addWidget(bottom_widget)
        splitter.setSizes([300, 500])
        try:
            splitter.setStretchFactor(0, 1)
            splitter.setStretchFactor(1, 4)
        except Exception:
            pass
        
        return page

    def show_fofa_settings(self):
        if self.page_settings is None:
            self.page_settings = self.create_settings_page()
            self.pages.addWidget(self.page_settings)
        self.pages.setCurrentWidget(self.page_settings)
        if hasattr(self, 'settings_tabs'):
            if hasattr(self, 'tab_api'):
                self.settings_tabs.setCurrentWidget(self.tab_api)
            else:
                for i in range(self.settings_tabs.count()):
                    txt = self.settings_tabs.tabText(i)
                    if txt in ("API 密钥", "API Keys"):
                        self.settings_tabs.setCurrentIndex(i)
                        break

    def open_settings_dialog(self, initial_tab: Optional[str] = None):
        try:
            print("[gui] settings: open dialog", flush=True)
        except Exception:
            pass
        dlg = QDialog(self)
        dlg.setWindowTitle(self.tr_text("设置", "Settings"))
        dlg.setModal(True)
        v = QVBoxLayout(dlg)
        content = self.create_settings_page()
        v.addWidget(content)
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(dlg.reject)
        v.addWidget(btns)
        try:
            if initial_tab and hasattr(self, 'settings_tabs'):
                # find tab by text
                for i in range(self.settings_tabs.count()):
                    if self.settings_tabs.tabText(i) == initial_tab:
                        self.settings_tabs.setCurrentIndex(i)
                        break
        except Exception:
            pass
        dlg.exec()

    def open_about_dialog(self):
        try:
            print("[gui] about: open dialog", flush=True)
        except Exception:
            pass
        dlg = QDialog(self)
        dlg.setWindowTitle(self.tr_text("关于", "About"))
        dlg.setModal(True)
        v = QVBoxLayout(dlg)
        w = self.create_about_page()
        v.addWidget(w)
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        btns.rejected.connect(dlg.reject)
        v.addWidget(btns)
        dlg.exec()

    def create_settings_page(self):
        page = QWidget()
        page.setObjectName("ContentPage")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)
        try:
            print("[gui] settings: begin", flush=True)
        except Exception:
            pass
        
        header = QLabel(self.tr_text("设置", "Settings"))
        header.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        layout.addWidget(header)
        
        # Tabs
        self.settings_tabs = QTabWidget()
        layout.addWidget(self.settings_tabs)
        
        # 外观设置已移除，遵循统一的原生风格
        
        # --- Tab 2: Network (Proxy) ---
        tab_network = QWidget()
        layout_net = QVBoxLayout(tab_network)
        layout_net.setContentsMargins(20, 20, 20, 20)
        
        proxy_group = QGroupBox(self.tr_text("代理配置", "Proxy Configuration"))
        proxy_layout = QVBoxLayout(proxy_group)
        
        self.proxy_enable = QCheckBox(self.tr_text("启用 SOCKS5/HTTP 代理", "Enable SOCKS5/HTTP Proxy"))
        self.proxy_enable.setChecked(False)
        self.proxy_enable.stateChanged.connect(self.toggle_proxy_fields)
        proxy_layout.addWidget(self.proxy_enable)
        
        proxy_grid = QHBoxLayout()
        
        # Host/Port
        self.proxy_host = QLineEdit()
        self.proxy_host.setPlaceholderText("127.0.0.1")
        self.proxy_port = QLineEdit()
        self.proxy_port.setPlaceholderText("8080")
        self.proxy_type_combo = QComboBox()
        self.proxy_type_combo.addItems(["socks5","socks4","http"])
        
        proxy_grid.addWidget(QLabel("Type:"))
        proxy_grid.addWidget(self.proxy_type_combo)
        proxy_grid.addWidget(QLabel("Host:"))
        proxy_grid.addWidget(self.proxy_host)
        proxy_grid.addWidget(QLabel("Port:"))
        proxy_grid.addWidget(self.proxy_port)
        
        proxy_layout.addLayout(proxy_grid)
        
        # Auth
        auth_grid = QHBoxLayout()
        self.proxy_user = QLineEdit()
        self.proxy_user.setPlaceholderText("Username (Optional)")
        self.proxy_pass = QLineEdit()
        self.proxy_pass.setPlaceholderText("Password (Optional)")
        self.proxy_pass.setEchoMode(QLineEdit.EchoMode.Password)
        
        auth_grid.addWidget(QLabel("User:"))
        auth_grid.addWidget(self.proxy_user)
        auth_grid.addWidget(QLabel("Pass:"))
        auth_grid.addWidget(self.proxy_pass)
        
        proxy_layout.addLayout(auth_grid)
        btns_row = QHBoxLayout()
        self.btn_test_proxy = QPushButton(self.tr_text("测试代理连通性","Test Proxy"))
        self.btn_test_proxy.clicked.connect(self.test_proxy_connectivity)
        btns_row.addWidget(self.btn_test_proxy)
        proxy_layout.addLayout(btns_row)
        self.toggle_proxy_fields() # Init state
        
        layout_net.addWidget(proxy_group)
        layout_net.addStretch()
        self.settings_tabs.addTab(tab_network, self.tr_text("网络", "Network"))
        
        # --- Tab: Remote ---
        tab_remote = QWidget()
        layout_remote = QVBoxLayout(tab_remote)
        layout_remote.setContentsMargins(20, 20, 20, 20)
        grp_remote = QGroupBox(self.tr_text("远端执行配置", "Remote Execution"))
        v_remote = QVBoxLayout(grp_remote)
        row_h = QHBoxLayout()
        row_h.addWidget(QLabel(self.tr_text("VPS IP：", "VPS IP:")))
        self.remote_host = QLineEdit()
        self.remote_host.setPlaceholderText("your-vps-ip")
        self.remote_host.setText(self.app_settings.get("remote", {}).get("host", ""))
        row_h.addWidget(self.remote_host)
        v_remote.addLayout(row_h)
        row_t = QHBoxLayout()
        row_t.addWidget(QLabel(self.tr_text("密码：", "Password:")))
        self.remote_token = QLineEdit()
        try:
            self.remote_token.setText(self.app_settings.get("remote", {}).get("password", "") or self.app_settings.get("remote", {}).get("token", ""))
        except Exception:
            self.remote_token.setText("")
        self.remote_token.setEchoMode(QLineEdit.EchoMode.Password)
        row_t.addWidget(self.remote_token)
        self.remote_show_token = QCheckBox(self.tr_text("显示", "Show"))
        self.remote_show_token.setChecked(False)
        self.remote_show_token.toggled.connect(
            lambda checked: self.remote_token.setEchoMode(
                QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
            )
        )
        row_t.addWidget(self.remote_show_token)
        v_remote.addLayout(row_t)
        row_p = QHBoxLayout()
        row_p.addWidget(QLabel(self.tr_text("端口：", "Port:")))
        self.remote_port = QSpinBox()
        self.remote_port.setRange(1, 65535)
        try:
            init_port = int(self.app_settings.get("remote", {}).get("port", 0) or 0)
        except Exception:
            init_port = 0
        self.remote_port.setValue(init_port if init_port > 0 else 8088)
        row_p.addWidget(self.remote_port)
        v_remote.addLayout(row_p)
        btn_gen_server = QPushButton(self.tr_text("生成后端脚本 (server.py)", "Generate Server Script (server.py)"))
        btn_gen_server.clicked.connect(self.generate_vps_server_script)
        v_remote.addWidget(btn_gen_server)
        btn_save_remote = QPushButton(self.tr_text("保存远端配置", "Save Remote"))
        btn_save_remote.clicked.connect(self.save_remote_settings)
        v_remote.addWidget(btn_save_remote)
        layout_remote.addWidget(grp_remote)
        layout_remote.addStretch()
        self.settings_tabs.addTab(tab_remote, self.tr_text("远端", "Remote"))
        
        # --- Tab 3: Performance & Data ---
        tab_perf = QWidget()
        layout_perf = QVBoxLayout(tab_perf)
        layout_perf.setContentsMargins(20, 20, 20, 20)
        
        # Performance
        perf_group = QGroupBox(self.tr_text("扫描性能", "Scanning Performance"))
        perf_layout = QVBoxLayout(perf_group)
        
        rate_row = QHBoxLayout()
        rate_row.addWidget(QLabel(self.tr_text("速率限制(包/秒)：", "Rate Limit (packets/sec):")))
        self.rate_spin = QSpinBox()
        self.rate_spin.setRange(1, 10000)
        self.rate_spin.setValue(1000)
        rate_row.addWidget(self.rate_spin)
        perf_layout.addLayout(rate_row)
        
        conc_row = QHBoxLayout()
        conc_row.addWidget(QLabel(self.tr_text("并发数：", "Concurrency (Threads/Tasks):")))
        self.conc_spin = QSpinBox()
        self.conc_spin.setRange(1, 5000)
        self.conc_spin.setValue(500)
        conc_row.addWidget(self.conc_spin)
        perf_layout.addLayout(conc_row)
        
        layout_perf.addWidget(perf_group)
        
        # Database
        db_group = QGroupBox(self.tr_text("指纹库", "Fingerprint Database"))
        db_layout = QVBoxLayout(db_group)
        db_layout.addWidget(QLabel("Location: config/fingerprints.json"))
        
        btn_update_fp = QPushButton(self.tr_text("立即更新指纹库", "Update Database Now"))
        btn_update_fp.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_BrowserReload))
        btn_update_fp.clicked.connect(self.update_fingerprints)
        db_layout.addWidget(btn_update_fp)
        
        layout_perf.addWidget(db_group)
        layout_perf.addStretch()
        self.settings_tabs.addTab(tab_perf, self.tr_text("性能", "Performance"))
        
        # --- Tab 4: API Keys ---
        tab_api = QWidget()
        layout_api = QVBoxLayout(tab_api)
        layout_api.setContentsMargins(20, 20, 20, 20)
        
        fofa_group = QGroupBox(self.tr_text("FOFA API", "FOFA API"))
        fofa_layout = QVBoxLayout(fofa_group)
        
        self.fofa_email = QLineEdit()
        self.fofa_email.setPlaceholderText(self.tr_text("邮箱", "email@example.com"))
        self.fofa_key = QLineEdit()
        self.fofa_key.setPlaceholderText(self.tr_text("API Key", "API Key"))
        self.fofa_key.setEchoMode(QLineEdit.EchoMode.Password)
        
        fofa_layout.addWidget(QLabel("Email:"))
        fofa_layout.addWidget(self.fofa_email)
        fofa_layout.addWidget(QLabel("Key:"))
        fofa_layout.addWidget(self.fofa_key)
        
        btn_save_fofa = QPushButton(self.tr_text("保存凭据", "Save Credentials"))
        btn_save_fofa.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogApplyButton))
        btn_save_fofa.clicked.connect(self.save_fofa_config)
        fofa_layout.addWidget(btn_save_fofa)
        
        layout_api.addWidget(fofa_group)
        self.api_fields = {}
        from .settings_store import DEFAULTS as _DEF
        api_defaults = _DEF.get("providers_api", {})
        groups = {
            "Censys": ["censys_api_id","censys_api_secret"],
            "Shodan": ["shodan_api_key"],
            "SecurityTrails": ["securitytrails_api"],
            "BinaryEdge": ["binaryedge_api"],
            "ZoomEye": ["zoomeye_api_usermail","zoomeye_api_password"],
            "VirusTotal": ["virustotal_api_key"],
        }
        self.api_more_groups = {
            "Hunter": ["hunter_api_key"],
            "FullHunt": ["fullhunt_api_key"],
            "CIRCL": ["circl_api_username","circl_api_password"],
            "RiskIQ": ["riskiq_api_username","riskiq_api_key"],
            "Google": ["google_api_id","google_api_key"],
            "Bing": ["bing_api_id","bing_api_key"],
            "Spyse": ["spyse_api_token"],
            "DNSDB": ["dnsdb_api_key"],
            "IPv4info": ["ipv4info_api_key"],
            "PassiveDNS": ["passivedns_api_addr","passivedns_api_token"],
            "Cloudflare": ["cloudflare_api_token"],
            "Github": ["github_api_user","github_api_token"],
            "Chinaz": ["chinaz_api"]
        }
        grp_common = QGroupBox(self.tr_text("常用平台", "Common Providers"))
        v_common = QVBoxLayout(grp_common)
        for prov, keys in groups.items():
            row = QHBoxLayout()
            lbl = QLabel(prov); lbl.setFixedWidth(110)
            row.addWidget(lbl)
            if len(keys) == 1:
                k = keys[0]
                edit = QLineEdit()
                edit.setText(self.app_settings.get("providers_api", {}).get(k, ""))
                if any(p in k for p in ["key","token","password","secret"]):
                    edit.setEchoMode(QLineEdit.EchoMode.Password)
                edit.setPlaceholderText(self.tr_text("API Key", "API Key"))
                self.api_fields[k] = edit
                row.addWidget(edit)
            else:
                wrap = QWidget(); hw = QHBoxLayout(wrap); hw.setContentsMargins(0,0,0,0)
                for k in keys:
                    e = QLineEdit()
                    e.setText(self.app_settings.get("providers_api", {}).get(k, ""))
                    if "id" in k or "user" in k or "mail" in k or "name" in k:
                        # visible
                        e.setPlaceholderText(k.replace("_"," ").title())
                    else:
                        e.setEchoMode(QLineEdit.EchoMode.Password)
                        e.setPlaceholderText(k.replace("_"," ").title())
                    self.api_fields[k] = e
                    hw.addWidget(e)
                row.addWidget(wrap)
            v_common.addLayout(row)
        layout_api.addWidget(grp_common)
        btn_more = QPushButton(self.tr_text("更多平台…", "More Providers…"))
        btn_more.clicked.connect(self.open_more_providers_dialog)
        layout_api.addWidget(btn_more)
        
        btn_save_api = QPushButton(self.tr_text("保存数据源 API", "Save Providers APIs"))
        btn_save_api.clicked.connect(self.save_providers_api_settings)
        layout_api.addWidget(btn_save_api)
        layout_api.addStretch()
        self.settings_tabs.addTab(tab_api, self.tr_text("API 密钥", "API Keys"))
        self.tab_api = tab_api
        
        
        
        # --- Tab 7: 语言 ---
        tab_lang = QWidget()
        layout_lang = QVBoxLayout(tab_lang)
        layout_lang.setContentsMargins(20, 20, 20, 20)
        rowl = QHBoxLayout()
        rowl.addWidget(QLabel(self.tr_text("语言：", "Language:")))
        self.lang_combo = QComboBox(); self.lang_combo.addItems(["中文","English"]); self.lang_combo.setCurrentIndex(0 if self.current_language=='zh' else 1)
        rowl.addWidget(self.lang_combo)
        layout_lang.addLayout(rowl)
        btn_save_lang = QPushButton(self.tr_text("保存语言", "Save Language"))
        btn_save_lang.clicked.connect(self.save_language)
        layout_lang.addWidget(btn_save_lang)
        layout_lang.addStretch()
        self.settings_tabs.addTab(tab_lang, self.tr_text("语言", "Language"))
        
        # Load Config
        self.load_fofa_config()
        
        try:
            print("[gui] settings: end", flush=True)
        except Exception:
            pass
        return page

    def open_more_providers_dialog(self):
        init_vals = self.app_settings.get("providers_api", {})
        dlg = MoreProvidersDialog(self, init_vals, getattr(self, "api_more_groups", {}), self.current_language == 'zh')
        if dlg.exec() == QDialog.DialogCode.Accepted:
            vals = dlg.values()
            for k, v in vals.items():
                if k not in self.api_fields:
                    holder = QLineEdit()
                    holder.setText(v)
                    self.api_fields[k] = holder
                else:
                    self.api_fields[k].setText(v)

    def build_api_toolbox(self):
        if getattr(self, "api_toolbox_built", False):
            return
        try:
            print("[gui] settings: build providers", flush=True)
        except Exception:
            pass
        from .settings_store import DEFAULTS as _DEF
        api_defaults = _DEF["providers_api"]
        toolbox = QToolBox()
        self.api_toolbox = toolbox
        def add_provider(title, keys):
            w = QWidget()
            v = QVBoxLayout(w)
            for k in keys:
                row = QHBoxLayout()
                row.addWidget(QLabel(k))
                edit = QLineEdit()
                edit.setText(self.app_settings.get("providers_api", {}).get(k, ""))
                if any(p in k for p in ["key","token","password","secret"]):
                    edit.setEchoMode(QLineEdit.EchoMode.Password)
                self.api_fields[k] = edit
                row.addWidget(edit)
                v.addLayout(row)
            v.addStretch()
            toolbox.addItem(w, title)
        groups = {
            "Censys": ["censys_api_id","censys_api_secret"],
            "Shodan": ["shodan_api_key"],
            "SecurityTrails": ["securitytrails_api"],
            "BinaryEdge": ["binaryedge_api"],
            "ZoomEye": ["zoomeye_api_usermail","zoomeye_api_password"],
            "VirusTotal": ["virustotal_api_key"],
            "Hunter": ["hunter_api_key"],
            "FullHunt": ["fullhunt_api_key"],
            "CIRCL": ["circl_api_username","circl_api_password"],
            "RiskIQ": ["riskiq_api_username","riskiq_api_key"],
            "Google": ["google_api_id","google_api_key"],
            "Bing": ["bing_api_id","bing_api_key"],
            "Spyse": ["spyse_api_token"],
            "DNSDB": ["dnsdb_api_key"],
            "IPv4info": ["ipv4info_api_key"],
            "PassiveDNS": ["passivedns_api_addr","passivedns_api_token"],
            "Cloudflare": ["cloudflare_api_token"],
            "Github": ["github_api_user","github_api_token"],
            "Chinaz": ["chinaz_api"]
        }
        commons = ["Censys","Shodan","SecurityTrails","VirusTotal","ZoomEye","BinaryEdge"]
        for name in commons:
            keys = groups.get(name, [])
            ks = [k for k in keys if k in api_defaults]
            if ks:
                add_provider(name, ks)
        self.api_more_groups = {k:v for k,v in groups.items() if k not in commons}
        btn_more = QPushButton(self.tr_text("更多提供商…", "More Providers…"))
        btn_more.clicked.connect(self.open_more_providers_dialog)
        # Attach into container
        if hasattr(self, "api_expand_layout") and self.api_expand_layout is not None:
            self.api_expand_layout.addWidget(toolbox)
            self.api_expand_layout.addWidget(btn_more)
        # Connect filter
        if hasattr(self, "api_filter") and self.api_filter is not None:
            def on_filter(text):
                text = text.strip().lower()
                if not text:
                    return
                for i in range(toolbox.count()):
                    title = toolbox.itemText(i).lower()
                    if text in title:
                        toolbox.setCurrentIndex(i)
                        break
            self.api_filter.textChanged.connect(on_filter)
        self.api_toolbox_built = True
        if hasattr(self, "api_expand_btn") and self.api_expand_btn:
            self.api_expand_btn.setParent(None)
            self.api_expand_btn = None

    def create_about_page(self):
        page = QWidget()
        page.setObjectName("ContentPage")
        layout = QVBoxLayout(page)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        title = QLabel(self.tr_text("秋水 QiuShui", "QiuShui"))
        title.setFont(QFont("Segoe UI", 26, QFont.Weight.Bold))
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(title)
        
        slogan = QLabel(self.tr_text("万象归秋水，余者皆微尘", "All flows return to QiuShui"))
        slogan.setFont(QFont("Segoe UI", 14, QFont.Weight.Medium))
        slogan.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(slogan)
        
        ver = QLabel(self.tr_text("版本 2.0.0 ｜ 秋水", "Version 2.0.0 | QiuShui"))
        ver.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(ver)
        
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setFrameShadow(QFrame.Shadow.Sunken)
        layout.addWidget(line)
        
        meta = QLabel(self.tr_text("作者：Sirius","Author: Sirius"))
        meta.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(meta)
        
        
        return page

    def on_port_mode_change(self, text):
        if text == "Custom":
            self.port_input.setEnabled(True)
        else:
            self.port_input.setEnabled(False)
            self.port_input.clear()

    def browse_wordlist(self):
        fname, _ = QFileDialog.getOpenFileName(self, "Select Wordlist", "", "Text Files (*.txt);;All Files (*)")
        if fname:
            self.wl_path.setText(fname)

    def apply_macos_style(self):
        style = """
QMainWindow { background: #F5F5F7; }
QWidget { color: #000; font-size: 14px; }
QWidget#ContentPage { background: rgba(255,255,255,0.7); border: 1px solid rgba(0,0,0,0.1); border-radius: 12px; }
QGroupBox { background: rgba(255,255,255,0.7); border: 1px solid rgba(0,0,0,0.1); border-radius: 12px; margin-top: 16px; padding: 12px; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 4px; color: #333; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit {
  background: #fff; border: 1px solid rgba(0,0,0,0.1); border-radius: 12px; padding: 8px 10px;
}
QTableWidget { background: #fff; border: 1px solid rgba(0,0,0,0.1); border-radius: 12px; }
QHeaderView::section { background: #fff; border: none; border-bottom: 1px solid rgba(0,0,0,0.08); padding: 8px; }
QProgressBar { background: #E5E5EA; border: 1px solid rgba(0,0,0,0.06); border-radius: 12px; text-align: center; padding: 3px; }
QProgressBar::chunk { background: #34C759; border-radius: 12px; }
QPushButton { background: #EFEFF4; color: #000; border: 1px solid rgba(0,0,0,0.1); border-radius: 12px; padding: 8px 16px; }
QPushButton:hover { background: #E5E5EA; }
QPushButton:pressed { background: #D1D1D6; }
QPushButton[primary="true"] { background: #007AFF; color: #fff; border: 1px solid #0077EE; }
QPushButton[primary="true"]:hover { background: #0A84FF; }
QPushButton[primary="true"]:pressed { background: #0064D2; }
QCheckBox::indicator { width: 18px; height: 18px; border-radius: 5px; border: 1px solid rgba(0,0,0,0.2); background: #fff; }
QCheckBox::indicator:hover { border-color: rgba(0,0,0,0.35); }
QCheckBox::indicator:checked { background: #007AFF; border: 1px solid #007AFF; }
/* Switch-like variant */
QCheckBox[switch="true"] { padding-left: 6px; }
QCheckBox[switch="true"]::indicator {
  width: 36px; height: 22px; border-radius: 11px;
  background: #D1D1D6; border: 1px solid rgba(0,0,0,0.15);
}
QCheckBox[switch="true"]::indicator:hover { background: #C7C7CC; }
QCheckBox[switch="true"]::indicator:checked { background: #34C759; border-color: #34C759; }
/* ToolBox headers */
QToolBox::tab {
  background: rgba(255,255,255,0.7);
  border: 1px solid rgba(0,0,0,0.08);
  border-radius: 12px; margin: 6px; padding: 10px;
}
QToolBox::tab:selected { background: #ffffff; }
QTabWidget::pane { border: none; }
"""
        try:
            self.setStyleSheet(style)
            f = QFont("Segoe UI", 12)
            QApplication.setFont(f)
        except Exception:
            pass

    def toggle_proxy_fields(self):
        if not hasattr(self, "proxy_enable"):
            return
        enabled = self.proxy_enable.isChecked()
        self.proxy_host.setEnabled(enabled)
        self.proxy_port.setEnabled(enabled)
        self.proxy_user.setEnabled(enabled)
        self.proxy_pass.setEnabled(enabled)
        self.proxy_type_combo.setEnabled(enabled)

    def get_proxy_config(self):
        if not hasattr(self, "proxy_enable"):
            raise RuntimeError("代理设置未初始化")
        if not self.proxy_enable.isChecked():
            return None
        if not all(hasattr(self, k) for k in ["proxy_host", "proxy_port", "proxy_user", "proxy_pass", "proxy_type_combo"]):
            raise RuntimeError("代理控件未初始化")
            
        host = self.proxy_host.text().strip()
        port = self.proxy_port.text().strip()
        if not host or not port:
            return None
            
        try:
            port = int(port)
        except:
            return None
            
        return ProxyConfig(
            proxy_type=self.proxy_type_combo.currentText().strip(),
            host=host,
            port=port,
            username=self.proxy_user.text().strip() or None,
            password=self.proxy_pass.text().strip() or None
        )

    def test_proxy_connectivity(self):
        try:
            cfg = self.get_proxy_config()
        except Exception as e:
            QMessageBox.critical(self, self.tr_text("失败","Failed"), self.tr_text("代理配置异常：","Proxy config error: ")+str(e))
            return
        if not cfg:
            QMessageBox.warning(self, self.tr_text("提示","Notice"), self.tr_text("未启用或未填写代理","Proxy not set"))
            return
        t = (cfg.proxy_type or "socks5").lower()
        ok = False
        err = ""
        try:
            if t == "http":
                p = {}
                if cfg.username and cfg.password:
                    url = f"http://{cfg.username}:{cfg.password}@{cfg.host}:{cfg.port}"
                else:
                    url = f"http://{cfg.host}:{cfg.port}"
                p = {"http": url, "https": url}
                r = requests.get("http://example.com", proxies=p, timeout=5)
                ok = r.status_code < 400
            else:
                if socks is None:
                    raise RuntimeError("PySocks 未安装")
                s = socks.socksocket()
                st = socks.SOCKS5 if "5" in t else socks.SOCKS4
                s.set_proxy(st, cfg.host, int(cfg.port), username=cfg.username, password=cfg.password)
                s.settimeout(5)
                s.connect(("example.com", 80))
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n")
                data = s.recv(64)
                s.close()
                ok = bool(data)
        except Exception as e:
            err = str(e)
        if ok:
            QMessageBox.information(self, self.tr_text("成功","Success"), self.tr_text("代理连通","Proxy reachable"))
        else:
            QMessageBox.critical(self, self.tr_text("失败","Failed"), self.tr_text("代理不可用：","Proxy error: ")+err)


    def start_port_scan(self):
        raw = self.target_input.text()
        parts = [p.strip() for p in raw.replace('\n', ',').split(',')]
        targets = [p for p in parts if p]
        if not any(targets):
            QMessageBox.warning(self, "Error", "Please enter targets")
            return

        # 检查远程VPS配置和用户选择
        remote_cfg = settings_store.get_remote_config()
        use_remote = hasattr(self, 'port_use_remote') and self.port_use_remote.isChecked()

        # 验证远程配置
        if use_remote and not remote_cfg.get("enabled"):
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text("未配置远程VPS，请在设置中配置", "Remote VPS not configured, please configure in Settings"))
            return

        # 显示扫描模式提示
        if use_remote:
            scan_mode = self.tr_text("远程VPS", "Remote VPS")
        else:
            scan_mode = self.tr_text("本地", "Local")
        print(f"[DEBUG] Port scan mode: {scan_mode}", flush=True)

        # Clear any leftover state from previous scans before starting new one
        if hasattr(self, 'active_port_workers') and self.active_port_workers:
            print(f"[DEBUG] Clearing {len(self.active_port_workers)} leftover workers from previous scan", flush=True)
            for w in list(self.active_port_workers.values()):
                try:
                    if w.isRunning():
                        w.stop()
                        w.wait(500)
                except Exception:
                    pass
            self.active_port_workers.clear()

        self.btn_start_port.setEnabled(False)
        self.btn_stop_port.setEnabled(True)
        self.port_table.setRowCount(0)
        self.progress_bar.setValue(0)
        self.progress_bar.setRange(0, 0) # Indeterminate
        self.status_bar.showMessage(self.tr_text(f"正在进行端口扫描... ({scan_mode})", f"Scanning Ports... ({scan_mode})"))

        try:
            try:
                proxy = self.get_proxy_config()
            except Exception as e:
                QMessageBox.warning(self, self.tr_text("提示","Notice"), self.tr_text("代理配置异常，将不使用代理：","Proxy config error, will ignore proxy: ")+str(e))
                proxy = None
            if not hasattr(self, 'active_port_workers'):
                self.active_port_workers = {}
            for t in targets:
                if t not in self.port_target_tables:
                    table = CopyableTableWidget()
                    table.setColumnCount(6)
                    table.setHorizontalHeaderLabels(["", "IP", "Port", "State", "Service", "Banner/Info"])
                    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
                    table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
                    table.setColumnWidth(0, 30)
                    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
                    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
                    table.setSelectionMode(table.SelectionMode.ExtendedSelection)
                    table.setSortingEnabled(True)
                    self.port_target_tables[t] = table
                    self.port_tabs.addTab(table, t)
                w = ScanWorker(
                    'port',
                    targets=[t],
                    ports=self.port_input.text(),
                    port_mode=self.port_mode.currentText(),
                    proxy=proxy,
                    rate=self.rate_spin.value() if hasattr(self, "rate_spin") else 2000,
                    concurrency=self.conc_spin.value() if hasattr(self, "conc_spin") else 500,
                    force_local=not use_remote  # Pass user's choice
                )
                def _handler(data, target=t):
                    items = data if isinstance(data, list) else [data]
                    self.add_port_rows(self.port_table, items)
                    self.add_port_rows(self.port_target_tables.get(target), items)
                w.progress_signal.connect(_handler)
                w.finished_signal.connect(lambda results, target=t: self.on_port_worker_finished(target, results))
                if hasattr(w, "error_signal"):
                    w.error_signal.connect(self.on_worker_error)
                self.active_port_workers[t] = w
                w.start()
        except Exception as e:
            print(f"[DEBUG] Error starting port scan: {e}", flush=True)
            import traceback
            traceback.print_exc()
            # Restore UI state on error
            self.btn_start_port.setEnabled(True)
            self.btn_stop_port.setEnabled(False)
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(0)
            QMessageBox.critical(self, self.tr_text("错误", "Error"), self.tr_text(f"启动端口扫描失败：\n{str(e)}", f"Failed to start port scan:\n{str(e)}"))

    def start_dir_scan(self):
        # Check remote VPS configuration and user choice
        remote_cfg = settings_store.get_remote_config()
        use_remote = hasattr(self, 'dir_use_remote') and self.dir_use_remote.isChecked()

        raw = self.url_input.text()
        urls = [u.strip() for u in raw.replace('\n', ',').split(',') if u.strip()]
        if not urls:
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text("请输入 URL", "Please enter URL"))
            return

        # Verify remote configuration if selected
        if use_remote and not remote_cfg.get("enabled"):
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text("未配置远程VPS，请在设置中配置", "Remote VPS not configured, please configure in Settings"))
            return

        wl_path = self.wl_path.text().strip()
        if not os.path.exists(wl_path):
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text("未找到字典文件", "Wordlist not found"))
            return

        # Clear any leftover state from previous scans before starting new one
        if hasattr(self, 'active_dir_workers') and self.active_dir_workers:
            print(f"[DEBUG] Clearing {len(self.active_dir_workers)} leftover dir workers from previous scan", flush=True)
            for w in list(self.active_dir_workers.values()):
                try:
                    if w.isRunning():
                        w.stop()
                        w.wait(500)
                except Exception:
                    pass
            self.active_dir_workers.clear()

        self.btn_start_dir.setEnabled(False)
        self.btn_stop_dir.setEnabled(True)
        self.dir_table.setRowCount(0)
        self.dir_progress.setValue(0)

        # Display scan mode hint
        if use_remote:
            scan_mode = self.tr_text("远程VPS", "Remote VPS")
        else:
            scan_mode = self.tr_text("本地", "Local")
        print(f"[DEBUG] Dir scan mode: {scan_mode}", flush=True)
        self.status_bar.showMessage(self.tr_text(f"正在枚举目录... ({scan_mode})", f"Enumerating Directories... ({scan_mode})"))
        
        with open(wl_path, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            total = len(lines)
            
        ext_text = self.ext_input.text().strip()
        extensions = [e.strip() for e in ext_text.split(',')] if ext_text else []
            
        # Runtime advanced options from dialog
        runtime_cfg = getattr(self, "dir_adv_override", None) or {}
        if getattr(self, "dir_adv_save_default", False) and runtime_cfg:
            cfg = settings_store.load_settings()
            cfg.setdefault("pathscan", {})
            try:
                cfg["pathscan"].update(runtime_cfg)
            except Exception:
                pass
            settings_store.save_settings(cfg)
            self.app_settings = cfg
            self.dir_adv_save_default = False
        # Pass use_remote to runtime_cfg
        runtime_cfg['use_remote'] = use_remote
        threads = self.conc_spin.value() if hasattr(self, "conc_spin") else 30
        if not hasattr(self, 'active_dir_workers'):
            self.active_dir_workers = {}
        for u in urls:
            if u not in self.dir_target_tables:
                table = CopyableTableWidget()
                table.setColumnCount(4)
                table.setHorizontalHeaderLabels(["", "URL", "Status", "Size"])
                table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
                table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
                table.setColumnWidth(0, 30)
                table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
                table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
                table.setSelectionMode(table.SelectionMode.ExtendedSelection)
                table.setSortingEnabled(True)
                self.dir_target_tables[u] = table
                self.dir_tabs.addTab(table, u)
            w = PathEnumWorker(url=u, wordlist_path=wl_path, threads=threads, timeout=10, extensions=extensions, runtime_cfg=runtime_cfg)
            def _handler(data, target=u):
                items = data if isinstance(data, list) else [data]
                self.add_dir_rows(self.dir_table, items, target=target)
                self.add_dir_rows(self.dir_target_tables.get(target), items)
            w.progress_signal.connect(_handler)
            w.finished_signal.connect(lambda results, target=u: self.on_dir_worker_finished(target, results))
            if hasattr(w, "error_signal"):
                w.error_signal.connect(self.on_worker_error)
            self.active_dir_workers[u] = w
            w.start()

    def stop_scan(self):
        print("[DEBUG] stop_scan called", flush=True)
        stopped = False

        if hasattr(self, 'active_port_workers') and self.active_port_workers:
            print(f"[DEBUG] Stopping {len(self.active_port_workers)} port workers", flush=True)
            try:
                for w in list(self.active_port_workers.values()):
                    w.stop()
                # 不立即quit，等待线程真正停止
                for w in list(self.active_port_workers.values()):
                    w.wait(1000)  # 最多等待1秒
                # Check if any workers are still running and force terminate if needed
                for w in list(self.active_port_workers.values()):
                    if w.isRunning():
                        print(f"[DEBUG] Worker still running, terminating...", flush=True)
                        w.terminate()
                        w.wait(500)
                self.active_port_workers.clear()
                # 恢复端口扫描按钮状态
                self.btn_start_port.setEnabled(True)
                self.btn_stop_port.setEnabled(False)
                self.progress_bar.setRange(0, 100)
                self.progress_bar.setValue(0)
                stopped = True
                print("[DEBUG] Port workers stopped, UI restored", flush=True)
            except Exception as e:
                print(f"[DEBUG] Error stopping port workers: {e}", flush=True)
        if hasattr(self, 'active_dir_workers') and self.active_dir_workers:
            print(f"[DEBUG] Stopping {len(self.active_dir_workers)} dir workers", flush=True)
            try:
                for w in list(self.active_dir_workers.values()):
                    w.stop()
                for w in list(self.active_dir_workers.values()):
                    w.wait(1000)
                # Check if any workers are still running and force terminate if needed
                for w in list(self.active_dir_workers.values()):
                    if w.isRunning():
                        print(f"[DEBUG] Dir worker still running, terminating...", flush=True)
                        w.terminate()
                        w.wait(500)
                self.active_dir_workers.clear()
                # 恢复目录扫描按钮状态
                self.btn_start_dir.setEnabled(True)
                self.btn_stop_dir.setEnabled(False)
                self.dir_progress.setRange(0, 100)
                self.dir_progress.setValue(0)
                stopped = True
                print("[DEBUG] Dir workers stopped, UI restored", flush=True)
            except Exception as e:
                print(f"[DEBUG] Error stopping dir workers: {e}", flush=True)
        if hasattr(self, 'active_sub_workers') and self.active_sub_workers:
            print(f"[DEBUG] Stopping {len(self.active_sub_workers)} sub workers", flush=True)
            try:
                for w in list(self.active_sub_workers.values()):
                    w.stop()
                for w in list(self.active_sub_workers.values()):
                    w.wait(1000)
                # Check if any workers are still running and force terminate if needed
                for w in list(self.active_sub_workers.values()):
                    if w.isRunning():
                        print(f"[DEBUG] Sub worker still running, terminating...", flush=True)
                        w.terminate()
                        w.wait(500)
                self.active_sub_workers.clear()
                # 恢复子域扫描按钮状态
                self.btn_start_sub.setEnabled(True)
                self.btn_stop_sub.setEnabled(False)
                stopped = True
                print("[DEBUG] Sub workers stopped, UI restored", flush=True)
            except Exception as e:
                print(f"[DEBUG] Error stopping sub workers: {e}", flush=True)
        if self.worker:
            print("[DEBUG] Stopping main worker", flush=True)
            try:
                self.worker.stop()
                self.worker.wait(1000)
                stopped = True
                print("[DEBUG] Main worker stopped", flush=True)
            except Exception as e:
                print(f"[DEBUG] Error stopping main worker: {e}", flush=True)

        if stopped:
            self.status_bar.showMessage(self.tr_text("已停止", "Stopped"))
            print("[DEBUG] Stop completed", flush=True)
        else:
            self.status_bar.showMessage(self.tr_text("没有活动的扫描任务", "No active scans"))
            print("[DEBUG] No active scans to stop", flush=True)
    
    def on_worker_error(self, message):
        # 显示详细的错误信息
        msg = str(message)
        print(f"[Worker Error] {msg}", flush=True)

        # 如果是本地扫描相关的错误，给出友好提示
        if "本地" in msg or "Local" in msg or "AsyncPortScanner" in msg:
            hint = self.tr_text(
                "\n\n提示：\n- 本地扫描会使用您本机的网络和CPU资源\n- 扫描大量端口可能较慢\n- 建议配置远程VPS以获得更好性能",
                "\n\nTips:\n- Local scanning uses your local network and CPU\n- Scanning many ports may be slow\n- Configure remote VPS for better performance"
            )
            msg += hint

        QMessageBox.critical(self, self.tr_text("运行出错", "Error"), msg)
            
    def on_port_result(self, res_data):
        if isinstance(res_data, list):
            items = res_data
        else:
            items = [res_data]
        self.add_port_rows(self.port_table, items)

    def add_port_rows(self, table, items):
        for res in items:
            try:
                table.setSortingEnabled(False)

                # 检查是否已存在相同的IP+Port组合（去重）
                ip = res.get('ip', '')
                port = str(res.get('port', 0))
                existing_row = -1

                for row in range(table.rowCount()):
                    row_ip = table.item(row, 1).text() if table.item(row, 1) else ''
                    row_port = table.item(row, 2).text() if table.item(row, 2) else ''
                    if row_ip == ip and row_port == port:
                        existing_row = row
                        break

                # 如果已存在，更新该行；否则插入新行
                if existing_row >= 0:
                    row = existing_row
                else:
                    row = table.rowCount()
                    table.insertRow(row)
                    chk_item = QTableWidgetItem()
                    chk_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                    chk_item.setCheckState(Qt.CheckState.Unchecked)
                    table.setItem(row, 0, chk_item)
                    table.setItem(row, 1, QTableWidgetItem(ip))
                    port_item = NumericTableWidgetItem(port)
                    table.setItem(row, 2, port_item)
                    table.setItem(row, 3, QTableWidgetItem("Open"))

                # 更新服务指纹信息
                table.setItem(row, 4, QTableWidgetItem(res.get('service', 'unknown')))
                info = []
                b = res.get('banner', '')
                if b:
                    info.append(f"Banner: {b[:50]}")
                if res.get('http_title'):
                    info.append(f"Title: {res['http_title']}")
                fps = res.get('fingerprints') or []
                if fps:
                    info.append(f"FPS: {', '.join(fps)}")
                fp = res.get('fingerprint', '')
                if fp:
                    info.append(fp)
                table.setItem(row, 5, QTableWidgetItem(" | ".join(info)))

                for c in range(1, 6):
                    it = table.item(row, c)
                    if it:
                        it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
                table.setSortingEnabled(True)
            except Exception:
                pass

    def on_dir_result(self, data):
        items = data if isinstance(data, list) else [data]
        self.add_dir_rows(self.dir_table, items)

    def add_dir_rows(self, table, items, target=None):
        for item_data in items:
            try:
                if '_progress' in item_data:
                    prog = item_data['_progress']
                    done = prog.get('done', 0)
                    total = prog.get('total', 100)
                    if total > 0:
                        self.dir_progress.setRange(0, total)
                        self.dir_progress.setValue(done)
                if 'url' in item_data and 'status' in item_data:
                    table.setSortingEnabled(False)

                    # 检查是否已存在相同的URL（去重）
                    url = str(item_data['url'])
                    existing_row = -1

                    for row in range(table.rowCount()):
                        row_url = table.item(row, 1).text() if table.item(row, 1) else ''
                        if row_url == url:
                            existing_row = row
                            break

                    # 如果已存在，更新该行；否则插入新行
                    if existing_row >= 0:
                        row = existing_row
                    else:
                        row = table.rowCount()
                        table.insertRow(row)
                        chk_item = QTableWidgetItem()
                        chk_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                        chk_item.setCheckState(Qt.CheckState.Unchecked)
                        if target is not None:
                            chk_item.setData(Qt.ItemDataRole.UserRole, target)
                        table.setItem(row, 0, chk_item)

                    table.setItem(row, 1, QTableWidgetItem(url))
                    status_item = NumericTableWidgetItem(str(item_data['status']))
                    table.setItem(row, 2, status_item)
                    size_item = NumericTableWidgetItem(str(item_data.get('length', 0)))
                    table.setItem(row, 3, size_item)
                    for c in range(1, 4):
                        it = table.item(row, c)
                        if it:
                            it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    table.setSortingEnabled(True)
            except Exception:
                pass

    def on_scan_finished(self, results):
        # Deprecated in multi-task mode; kept for backward compatibility
        try:
            self.port_table.setSortingEnabled(True)
        except Exception:
            pass
        try:
            self.dir_table.setSortingEnabled(True)
        except Exception:
            pass
        self.status_bar.showMessage(self.tr_text("扫描完成", "Scan Finished"))

    def on_port_worker_finished(self, target, results):
        print(f"[DEBUG] Port worker finished for target: {target}, results: {len(results)}", flush=True)
        try:
            if hasattr(self, 'active_port_workers') and target in self.active_port_workers:
                self.active_port_workers.pop(target, None)
                print(f"[DEBUG] Removed worker from active_port_workers, remaining: {len(self.active_port_workers)}", flush=True)
        except Exception as e:
            print(f"[DEBUG] Error removing worker: {e}", flush=True)

        # 无论如何，只要没有活动的worker了，就恢复按钮状态
        if not getattr(self, 'active_port_workers', {}) or len(self.active_port_workers) == 0:
            print("[DEBUG] All port workers finished, restoring UI", flush=True)
            self.btn_start_port.setEnabled(True)
            self.btn_stop_port.setEnabled(False)
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(100)
            try:
                self.port_table.setSortingEnabled(True)
                for t, tbl in self.port_target_tables.items():
                    tbl.setSortingEnabled(True)
            except Exception:
                pass
            self.status_bar.showMessage(self.tr_text("端口扫描完成", "Port scan finished"))

    def on_dir_worker_finished(self, target, results):
        try:
            if hasattr(self, 'active_dir_workers') and target in self.active_dir_workers:
                self.active_dir_workers.pop(target, None)
        except Exception:
            pass
        if not getattr(self, 'active_dir_workers', {}):
            self.btn_start_dir.setEnabled(True)
            self.btn_stop_dir.setEnabled(False)
            try:
                self.dir_progress.setRange(0, 100)
                self.dir_progress.setValue(100)
                self.dir_table.setSortingEnabled(True)
                for t, tbl in self.dir_target_tables.items():
                    tbl.setSortingEnabled(True)
            except Exception:
                pass
            self.status_bar.showMessage(self.tr_text("目录扫描完成", "Directory scan finished"))

    def on_sub_worker_finished(self, target, results):
        try:
            if hasattr(self, 'active_sub_workers') and target in self.active_sub_workers:
                self.active_sub_workers.pop(target, None)
        except Exception:
            pass
        if not getattr(self, 'active_sub_workers', {}):
            self.btn_start_sub.setEnabled(True)
            self.btn_stop_sub.setEnabled(False)
            try:
                self.sub_progress.setRange(0, 100)
                self.sub_progress.setValue(100)
            except Exception:
                pass
            self.status_bar.showMessage(self.tr_text("子域扫描完成", "Subdomain scan finished"))
    
    def apply_dir_filter(self):
        show_2 = self.chip_2xx.isChecked()
        show_3 = self.chip_3xx.isChecked()
        show_4 = self.chip_4xx.isChecked()
        show_5 = self.chip_5xx.isChecked()
        for row in range(self.dir_table.rowCount()):
            item = self.dir_table.item(row, 2)
            if not item:
                self.dir_table.setRowHidden(row, False)
                continue
            try:
                code = int(item.text())
            except Exception:
                self.dir_table.setRowHidden(row, False)
                continue
            grp = code // 100
            visible = (grp == 2 and show_2) or (grp == 3 and show_3) or (grp == 4 and show_4) or (grp == 5 and show_5) or grp not in (2,3,4,5)
            self.dir_table.setRowHidden(row, not visible)

    def open_dir_advanced(self):
        init_cfg = settings_store.load_settings().get("pathscan", {})
        dlg = PathScanAdvancedDialog(self, init_cfg, self.current_language == 'zh')
        if dlg.exec() == QDialog.DialogCode.Accepted:
            cfg, save_default = dlg.get_config()
            self.dir_adv_override = cfg
            self.dir_adv_save_default = save_default
            summary = f"{cfg.get('http_method','GET')} | {'R' if cfg.get('recursive') else 'NR'} | D{cfg.get('recursion_depth',1)}"
            self.dir_adv_summary.setText(summary)
        else:
            pass
    
    def open_sub_advanced(self):
        init_cfg = settings_store.load_settings().get("subscan", {})
        dlg = SubscanAdvancedDialog(self, init_cfg, self.current_language == 'zh')
        if dlg.exec() == QDialog.DialogCode.Accepted:
            cfg, save_default = dlg.get_config()
            self.sub_adv_override = cfg
            self.sub_adv_save_default = save_default
            summary = f"{'Brute' if cfg.get('enable_brute_module',True) else 'NoBrute'} | {cfg.get('http_request_port','small')} | {'Alive' if cfg.get('result_export_alive',False) else 'All'}"
            self.sub_adv_summary.setText(summary)
        else:
            pass
    
    def set_table_selection(self, table, checked: bool):
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if item:
                item.setCheckState(state)

    def close_result_tab(self, index, tab_widget):
        """关闭扫描结果tab"""
        try:
            if index < 0:
                return

            # 不允许关闭第一个tab("全部")
            if index == 0:
                return

            # 获取tab的文本(目标名称)
            tab_text = tab_widget.tabText(index)

            if not tab_text:
                print(f"[DEBUG] Warning: tab_text is empty for index {index}", flush=True)
                return

            # 从对应的字典中移除（分开检查每个属性，避免 if-elif 链中的短路求值问题）
            # 检查端口扫描标签页
            if hasattr(self, 'port_tabs') and tab_widget == self.port_tabs:
                if hasattr(self, 'port_target_tables') and tab_text in self.port_target_tables:
                    del self.port_target_tables[tab_text]
                    print(f"[DEBUG] Closed port scan tab: {tab_text}", flush=True)

            # 检查子域扫描标签页
            elif hasattr(self, 'sub_tabs') and tab_widget == self.sub_tabs:
                if hasattr(self, 'sub_target_tables') and tab_text in self.sub_target_tables:
                    del self.sub_target_tables[tab_text]
                    print(f"[DEBUG] Closed subdomain scan tab: {tab_text}", flush=True)

            # 检查目录扫描标签页
            elif hasattr(self, 'dir_tabs') and tab_widget == self.dir_tabs:
                if hasattr(self, 'dir_target_tables') and tab_text in self.dir_target_tables:
                    del self.dir_target_tables[tab_text]
                    # 同步删除"全部"表中属于该目标的行
                    self._remove_dir_table_rows_by_target(tab_text)
                    print(f"[DEBUG] Closed directory scan tab: {tab_text}", flush=True)

            # 移除tab
            tab_widget.removeTab(index)
            print(f"[DEBUG] Successfully removed tab at index {index}", flush=True)
        except Exception as e:
            print(f"[DEBUG] Error closing tab: {e}", flush=True)
            import traceback
            traceback.print_exc()

    def _remove_dir_table_rows_by_target(self, target):
        try:
            from PyQt6.QtCore import Qt
            rows_to_remove = []
            for row in range(self.dir_table.rowCount()):
                item = self.dir_table.item(row, 0)
                if item and item.data(Qt.ItemDataRole.UserRole) == target:
                    rows_to_remove.append(row)
            for row in reversed(rows_to_remove):
                self.dir_table.removeRow(row)
            print(f"[DEBUG] Removed {len(rows_to_remove)} rows for target: {target}", flush=True)
        except Exception as e:
            print(f"[DEBUG] Error removing rows for target {target}: {e}", flush=True)
            import traceback
            traceback.print_exc()

    def export_results(self, table):
        if table.rowCount() == 0:
            QMessageBox.warning(self, "Warning", "No results to export.")
            return

        # Check for selected rows
        checked_rows = []
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if item and item.checkState() == Qt.CheckState.Checked:
                checked_rows.append(row)
        
        export_mode = "all"
        if checked_rows:
            reply = QMessageBox.question(self, "Export Options", 
                                        f"{len(checked_rows)} rows selected.\nExport selected only?",
                                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel)
            if reply == QMessageBox.StandardButton.Cancel:
                return
            if reply == QMessageBox.StandardButton.Yes:
                export_mode = "selected"

        # Get all column headers (Skip col 0 if it's checkbox)
        # Assuming col 0 is checkbox if we are in this new mode
        # But Fofa table doesn't have checkboxes yet?
        # Fofa table uses old structure. I should check column count or type.
        # Fofa table has 9 cols. Port has 6 (was 5). Dir has 4 (was 3).
        # Let's check header label of col 0.
        
        start_col = 0
        header_0 = table.horizontalHeaderItem(0)
        if header_0 and header_0.text() == "": # Checkbox column has empty header
            start_col = 1
            
        headers = [table.horizontalHeaderItem(i).text() for i in range(start_col, table.columnCount())]
        
        # Show selection dialog
        dialog = ColumnSelectionDialog(headers, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            selected_indices = dialog.get_selected_indices() # Indices relative to `headers` list
            
            if not selected_indices:
                QMessageBox.warning(self, "Warning", "No columns selected.")
                return
                
            path, _ = QFileDialog.getSaveFileName(self, "Save CSV", "", "CSV Files (*.csv)")
            if path:
                try:
                    with open(path, 'w', newline='', encoding='utf-8') as f:
                        writer = csv.writer(f)
                        
                        # Write headers
                        selected_headers = [headers[i] for i in selected_indices]
                        writer.writerow(selected_headers)
                        
                        # Write data (only visible rows)
                        for row in range(table.rowCount()):
                            if table.isRowHidden(row):
                                continue
                            
                            # Filter selected rows
                            if export_mode == "selected" and row not in checked_rows:
                                continue
                                
                            row_data = []
                            for col_idx in selected_indices:
                                # Map back to table column index
                                table_col = col_idx + start_col
                                item = table.item(row, table_col)
                                # For sortable items, we stored data in DisplayRole, but text() should still work if set?
                                # QTableWidgetItem text() returns what was set via setText() or constructor.
                                # If we only set Data, text() might be empty?
                                # Let's check.
                                # Port item: QTableWidgetItem(); setData(DisplayRole, int)
                                # Does it render text? Yes. Does .text() return it?
                                # Usually yes, but safer to use item.data(Qt.ItemDataRole.DisplayRole)
                                
                                val = ""
                                if item:
                                    val = item.text()
                                    if not val: # If text is empty, try data
                                        d = item.data(Qt.ItemDataRole.DisplayRole)
                                        if d is not None:
                                            val = str(d)
                                            
                                row_data.append(val)
                            writer.writerow(row_data)
                            
                    QMessageBox.information(self, "Success", f"Exported to {path}")
                except Exception as e:
                    QMessageBox.critical(self, "Error", f"Failed to export: {e}")

    def update_fingerprints(self):
        self.update_worker = UpdateWorker()
        self.update_worker.finished_signal.connect(self.on_update_finished)
        self.update_worker.start()
        QMessageBox.information(self, "Update Started", "Fingerprint update started in background...")
        
    def on_update_finished(self, msg):
        QMessageBox.information(self, "Update Finished", msg)

    # --- FOFA Methods ---
    def load_fofa_config(self):
        try:
            cfg = settings_store.load_settings()
            prov = cfg.get("providers_api", {})
            email = prov.get("fofa_api_email", "")
            key = prov.get("fofa_api_key", "")
            if not email or not key:
                fofa = cfg.get("fofa", {})
                email = email or fofa.get("email", "")
                key = key or fofa.get("key", "")
            self.fofa_email.setText(email)
            self.fofa_key.setText(key)
        except Exception:
            pass

    def save_fofa_config(self):
        try:
            cfg = settings_store.load_settings()
            cfg.setdefault("providers_api", {})
            cfg["providers_api"]["fofa_api_email"] = self.fofa_email.text().strip()
            cfg["providers_api"]["fofa_api_key"] = self.fofa_key.text().strip()
            # 统一配置：移除独立 fofa 节点，避免双份
            if "fofa" in cfg:
                try:
                    del cfg["fofa"]
                except Exception:
                    pass
            settings_store.save_settings(cfg)
            QMessageBox.information(self, self.tr_text("成功", "Success"), self.tr_text("配置已保存", "Configuration saved!"))
        except Exception as e:
            QMessageBox.warning(self, self.tr_text("错误", "Error"), self.tr_text(f"保存失败：{e}", f"Failed to save config: {e}"))

    def start_fofa_search(self):
        try:
            email = self.fofa_email.text().strip()
            key = self.fofa_key.text().strip()
        except Exception:
            prov = self.app_settings.get("providers_api", {})
            email = (prov.get("fofa_api_email") or "").strip()
            key = (prov.get("fofa_api_key") or "").strip()
        query = self.fofa_query.text().strip()
        
        if not email or not key:
            QMessageBox.warning(self, "Error", "Please configure FOFA Email and Key in Settings.")
            # Switch to settings page
            self.show_fofa_settings()
            return
        if not query:
            QMessageBox.warning(self, "Error", "Please enter a query.")
            return
            
        self.btn_fofa_search.setEnabled(False)
        self.fofa_table.setRowCount(0)
        self.status_bar.showMessage("Searching FOFA...")
        
        try:
            proxy = self.get_proxy_config()
        except Exception as e:
            QMessageBox.warning(self, "Warning", f"Proxy config error, will ignore proxy: {e}")
            proxy = None
        self.fofa_worker = FofaWorker(email, key, query, self.fofa_size.value(), proxy)
        self.fofa_worker.finished_signal.connect(self.on_fofa_finished)
        self.fofa_worker.start()
        
    def on_fofa_finished(self, results):
        self.btn_fofa_search.setEnabled(True)
        self.status_bar.showMessage(f"FOFA Search Finished. Found {len(results) if isinstance(results, list) else 0} results.")
        
        if isinstance(results, dict) and 'error' in results:
            QMessageBox.warning(self, "Error", results['error'])
            return
            
        if not results:
            QMessageBox.information(self, "Info", "No results found.")
            return
            
        # Results format: [ip, port, protocol, host, title, server, product, country, asn, org]
        # We mapped fields="ip,port,protocol,host,title,server,product,country_name,as_number,as_organization"
        # API returns list of lists in order
        
        for item in results:
            row = self.fofa_table.rowCount()
            self.fofa_table.insertRow(row)
            # Table columns: IP, Port, Protocol, Host, Title, Server, Product, ASN, Org
            # Item: [ip, port, proto, host, title, server, product, country, asn, org]
            
            # Helper to safe get
            def get_item(idx):
                return str(item[idx]) if idx < len(item) else ""
                
            self.fofa_table.setItem(row, 0, QTableWidgetItem(get_item(0)))
            self.fofa_table.setItem(row, 1, QTableWidgetItem(get_item(1)))
            self.fofa_table.setItem(row, 2, QTableWidgetItem(get_item(2)))
            self.fofa_table.setItem(row, 3, QTableWidgetItem(get_item(3)))
            self.fofa_table.setItem(row, 4, QTableWidgetItem(get_item(4)))
            self.fofa_table.setItem(row, 5, QTableWidgetItem(get_item(5)))
            self.fofa_table.setItem(row, 6, QTableWidgetItem(get_item(6)))
            self.fofa_table.setItem(row, 7, QTableWidgetItem(get_item(8))) # ASN
            self.fofa_table.setItem(row, 8, QTableWidgetItem(get_item(9))) # Org
            try:
                for c in range(self.fofa_table.columnCount()):
                    it = self.fofa_table.item(row, c)
                    if it:
                        it.setFlags(it.flags() & ~Qt.ItemFlag.ItemIsEditable)
            except Exception:
                pass
            
        QMessageBox.information(self, "Success", f"Found {len(results)} results.")

    def apply_fofa_filter(self, _=None):
        col_idx = self.fofa_filter_col.currentIndex()
        text = self.fofa_filter_val.text().lower()
        
        for row in range(self.fofa_table.rowCount()):
            hidden = True
            if col_idx == 0: # All
                for col in range(self.fofa_table.columnCount()):
                    item = self.fofa_table.item(row, col)
                    if item and text in item.text().lower():
                        hidden = False
                        break
            else: # Specific column (index - 1)
                item = self.fofa_table.item(row, col_idx - 1)
                if item and text in item.text().lower():
                    hidden = False
            
            self.fofa_table.setRowHidden(row, hidden)

class PathScanAdvancedDialog(QDialog):
    def __init__(self, parent, init_cfg, zh=True):
        super().__init__(parent)
        self.setWindowTitle("高级选项" if zh else "Advanced Options")
        v = QVBoxLayout(self)
        grid = QHBoxLayout()
        left = QVBoxLayout(); right = QVBoxLayout()
        rowm = QHBoxLayout()
        rowm.addWidget(QLabel("HTTP 方法：" if zh else "HTTP Method:"))
        self.m_method = QComboBox(); self.m_method.addItems(["GET","HEAD","POST","PUT","DELETE","OPTIONS"]); self.m_method.setCurrentText(init_cfg.get("http_method","GET"))
        rowm.addWidget(self.m_method); left.addLayout(rowm)
        self.m_redirect = QCheckBox("跟随重定向" if zh else "Follow Redirects"); self.m_redirect.setChecked(bool(init_cfg.get("follow_redirects", False))); left.addWidget(self.m_redirect)
        self.m_recursive = QCheckBox("递归扫描" if zh else "Recursive"); self.m_recursive.setChecked(bool(init_cfg.get("recursive", False))); left.addWidget(self.m_recursive)
        rowd = QHBoxLayout()
        rowd.addWidget(QLabel("递归深度：" if zh else "Depth:"))
        self.m_depth = QSpinBox(); self.m_depth.setRange(0,10); self.m_depth.setValue(int(init_cfg.get("recursion_depth",1))); rowd.addWidget(self.m_depth)
        left.addLayout(rowd)
        left.addWidget(QLabel("仅包含状态码(逗号)：" if zh else "Include Status (comma):"))
        self.m_include = QLineEdit(init_cfg.get("include_status","")); left.addWidget(self.m_include)
        left.addWidget(QLabel("排除状态码(逗号)：" if zh else "Exclude Status (comma):"))
        self.m_exclude = QLineEdit(init_cfg.get("exclude_status","")); left.addWidget(self.m_exclude)
        rrate = QHBoxLayout()
        rrate.addWidget(QLabel("最大速率(请求/秒)：" if zh else "Max Rate (req/s):"))
        self.m_maxrate = QSpinBox(); self.m_maxrate.setRange(0,10000); self.m_maxrate.setValue(int(init_cfg.get("max_rate",0))); rrate.addWidget(self.m_maxrate)
        rrate.addWidget(QLabel("延迟(秒)：" if zh else "Delay (s):"))
        self.m_delay = QDoubleSpinBox(); self.m_delay.setRange(0,10); self.m_delay.setSingleStep(0.1); self.m_delay.setValue(float(init_cfg.get("delay",0.0))); rrate.addWidget(self.m_delay)
        left.addLayout(rrate)
        rp = QHBoxLayout(); rp.addWidget(QLabel("代理：" if zh else "Proxy:")); self.m_proxy = QLineEdit(init_cfg.get("proxy","")); rp.addWidget(self.m_proxy); right.addLayout(rp)
        rpa = QHBoxLayout(); rpa.addWidget(QLabel("代理认证(user:pass)：" if zh else "Proxy Auth (user:pass):")); self.m_proxy_auth = QLineEdit(init_cfg.get("proxy_auth","")); self.m_proxy_auth.setEchoMode(QLineEdit.EchoMode.Password); rpa.addWidget(self.m_proxy_auth); right.addLayout(rpa)
        rat = QHBoxLayout(); rat.addWidget(QLabel("认证类型：" if zh else "Auth Type:")); self.m_auth_type = QComboBox(); self.m_auth_type.addItems(["basic","digest","ntlm","bearer"]); self.m_auth_type.setCurrentText(init_cfg.get("auth_type","basic")); rat.addWidget(self.m_auth_type); right.addLayout(rat)
        rac = QHBoxLayout(); rac.addWidget(QLabel("认证凭据(user:pass/token)：" if zh else "Auth Credential (user:pass/token):")); self.m_auth = QLineEdit(init_cfg.get("auth","")); self.m_auth.setEchoMode(QLineEdit.EchoMode.Password); rac.addWidget(self.m_auth); right.addLayout(rac)
        rua = QHBoxLayout(); rua.addWidget(QLabel("User-Agent:")); self.m_ua = QLineEdit(init_cfg.get("user_agent","")); rua.addWidget(self.m_ua); right.addLayout(rua)
        rck = QHBoxLayout(); rck.addWidget(QLabel("Cookie:")); self.m_cookie = QLineEdit(init_cfg.get("cookie","")); rck.addWidget(self.m_cookie); right.addLayout(rck)
        self.m_random = QCheckBox("随机UA" if zh else "Random UA"); self.m_random.setChecked(bool(init_cfg.get("random_agents", False))); right.addWidget(self.m_random)
        right.addWidget(QLabel("请求头(JSON)：" if zh else "Headers (JSON):"))
        self.m_headers = QPlainTextEdit(); self.m_headers.setPlainText(init_cfg.get("headers_json","")); self.m_headers.setFixedHeight(120); right.addWidget(self.m_headers)
        grid.addLayout(left); grid.addLayout(right)
        v.addLayout(grid)
        footer = QHBoxLayout()
        self.chk_save_default = QCheckBox("保存为默认" if zh else "Save as default"); footer.addWidget(self.chk_save_default); footer.addStretch()
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(self.accept); btns.rejected.connect(self.reject)
        v.addLayout(footer); v.addWidget(btns)

    def get_config(self):
        cfg = {
            "http_method": self.m_method.currentText(),
            "follow_redirects": self.m_redirect.isChecked(),
            "recursive": self.m_recursive.isChecked(),
            "recursion_depth": self.m_depth.value(),
            "include_status": self.m_include.text().strip(),
            "exclude_status": self.m_exclude.text().strip(),
            "max_rate": self.m_maxrate.value(),
            "delay": self.m_delay.value(),
            "proxy": self.m_proxy.text().strip(),
            "proxy_auth": self.m_proxy_auth.text().strip(),
            "auth_type": self.m_auth_type.currentText(),
            "auth": self.m_auth.text().strip(),
            "user_agent": self.m_ua.text().strip(),
            "cookie": self.m_cookie.text().strip(),
            "random_agents": self.m_random.isChecked(),
            "headers_json": self.m_headers.toPlainText().strip()
        }
        return cfg, self.chk_save_default.isChecked()

class MoreProvidersDialog(QDialog):
    def __init__(self, parent, init_values: dict, groups: dict, zh=True):
        super().__init__(parent)
        self.setWindowTitle("更多提供商" if zh else "More Providers")
        self._fields = {}
        v = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        grid = QVBoxLayout(content)
        for name, keys in groups.items():
            box = QGroupBox(name)
            bv = QVBoxLayout(box)
            for k in keys:
                row = QHBoxLayout()
                row.addWidget(QLabel(k))
                edit = QLineEdit()
                edit.setText(init_values.get(k, ""))
                if any(p in k for p in ["key","token","password","secret"]):
                    edit.setEchoMode(QLineEdit.EchoMode.Password)
                self._fields[k] = edit
                row.addWidget(edit)
                bv.addLayout(row)
            grid.addWidget(box)
        grid.addStretch()
        content.setLayout(grid)
        scroll.setWidget(content)
        v.addWidget(scroll)
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(self.accept); btns.rejected.connect(self.reject)
        v.addWidget(btns)

    def values(self) -> dict:
        out = {}
        for k, w in self._fields.items():
            out[k] = w.text().strip()
        return out

class SubscanAdvancedDialog(QDialog):
    def __init__(self, parent, init_cfg, zh=True):
        super().__init__(parent)
        self.setWindowTitle("高级选项" if zh else "Advanced Options")
        v = QVBoxLayout(self)
        # Modules
        grp_mod = QGroupBox("模块" if zh else "Modules")
        mv = QVBoxLayout(grp_mod)
        self.m_brute = QCheckBox("启用爆破模块" if zh else "Enable brute module")
        self.m_brute.setChecked(bool(init_cfg.get("enable_brute_module", True)))
        brute_tip = "使用字典进行子域暴力破解枚举（速度较慢但覆盖面广）" if zh else "Brute force subdomain enumeration using wordlist (slower but comprehensive)"
        self.m_brute.setToolTip(brute_tip)
        mv.addWidget(self.m_brute)

        self.m_dns = QCheckBox("启用DNS解析" if zh else "Enable DNS resolve")
        self.m_dns.setChecked(bool(init_cfg.get("enable_dns_resolve", True)))
        dns_tip = "解析子域名的IP地址（推荐启用以验证存活）" if zh else "Resolve IP addresses for subdomains (recommended to verify aliveness)"
        self.m_dns.setToolTip(dns_tip)
        mv.addWidget(self.m_dns)

        self.m_req = QCheckBox("启用HTTP请求" if zh else "Enable HTTP request")
        self.m_req.setChecked(bool(init_cfg.get("enable_http_request", True)))
        req_tip = "发起HTTP请求获取状态码和网页标题（较慢但信息更全）" if zh else "Make HTTP requests to get status codes and page titles (slower but more informative)"
        self.m_req.setToolTip(req_tip)
        mv.addWidget(self.m_req)

        self.m_finder = QCheckBox("启用Finder模块" if zh else "Enable Finder module")
        self.m_finder.setChecked(bool(init_cfg.get("enable_finder_module", True)))
        finder_tip = "使用Finder算法发现更多子域变体" if zh else "Use Finder algorithm to discover more subdomain variations"
        self.m_finder.setToolTip(finder_tip)
        mv.addWidget(self.m_finder)

        self.m_altdns = QCheckBox("启用Altdns模块" if zh else "Enable Altdns module")
        self.m_altdns.setChecked(bool(init_cfg.get("enable_altdns_module", True)))
        altdns_tip = "使用Altdns生成排列组合子域" if zh else "Generate permutations and combinations of subdomains"
        self.m_altdns.setToolTip(altdns_tip)
        mv.addWidget(self.m_altdns)

        self.m_enrich = QCheckBox("启用信息富化" if zh else "Enable Enrich module")
        self.m_enrich.setChecked(bool(init_cfg.get("enable_enrich_module", True)))
        enrich_tip = "额外收集子域的详细信息（如证书、DNS记录等）" if zh else "Collect additional information about subdomains (certificates, DNS records, etc.)"
        self.m_enrich.setToolTip(enrich_tip)
        mv.addWidget(self.m_enrich)

        self.m_takeover = QCheckBox("启用接管检测" if zh else "Enable Takeover check")
        self.m_takeover.setChecked(bool(init_cfg.get("enable_takeover_check", False)))
        takeover_tip = "检测子域名接管漏洞（需要额外时间，安全测试推荐）" if zh else "Check for subdomain takeover vulnerabilities (takes extra time, recommended for security testing)"
        self.m_takeover.setToolTip(takeover_tip)
        mv.addWidget(self.m_takeover)

        v.addWidget(grp_mod)
        # Runtime and export
        grp_rt = QGroupBox("运行参数" if zh else "Runtime")
        rv = QVBoxLayout(grp_rt)
        rowp = QHBoxLayout(); rowp.addWidget(QLabel("请求端口范围：" if zh else "HTTP Request Port Range:"))
        self.m_port = QComboBox(); self.m_port.addItems(["small","medium","large"]); self.m_port.setCurrentText(init_cfg.get("http_request_port","small")); rowp.addWidget(self.m_port)
        rv.addLayout(rowp)
        rowfmt = QHBoxLayout()
        self.m_alive = QCheckBox("仅导出存活" if zh else "Export alive only"); self.m_alive.setChecked(bool(init_cfg.get("result_export_alive", False))); rowfmt.addWidget(self.m_alive)
        rowfmt.addWidget(QLabel("导出格式：" if zh else "Format:")); self.m_fmt = QComboBox(); self.m_fmt.addItems(["csv","json"]); self.m_fmt.setCurrentText(init_cfg.get("result_save_format","csv")); rowfmt.addWidget(self.m_fmt)
        rv.addLayout(rowfmt)
        rowpath = QHBoxLayout(); rowpath.addWidget(QLabel("导出路径：" if zh else "Export Path:"))
        self.m_path = QLineEdit(str(init_cfg.get("result_save_path") or "")); rowpath.addWidget(self.m_path); rv.addLayout(rowpath)
        v.addWidget(grp_rt)
        # Footer
        footer = QHBoxLayout()
        self.chk_save_default = QCheckBox("保存为默认" if zh else "Save as default"); footer.addWidget(self.chk_save_default); footer.addStretch()
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(self.accept); btns.rejected.connect(self.reject)
        v.addLayout(footer); v.addWidget(btns)

    def get_config(self):
        cfg = {
            "enable_brute_module": self.m_brute.isChecked(),
            "enable_dns_resolve": self.m_dns.isChecked(),
            "enable_http_request": self.m_req.isChecked(),
            "enable_finder_module": self.m_finder.isChecked(),
            "enable_altdns_module": self.m_altdns.isChecked(),
            "enable_enrich_module": self.m_enrich.isChecked(),
            "enable_takeover_check": self.m_takeover.isChecked(),
            "http_request_port": self.m_port.currentText(),
            "result_export_alive": self.m_alive.isChecked(),
            "result_save_format": self.m_fmt.currentText(),
            "result_save_path": self.m_path.text().strip() or None
        }
        return cfg, self.chk_save_default.isChecked()
