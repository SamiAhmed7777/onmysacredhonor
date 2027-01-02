"""Actual Tk widget smoke. Hosted Linux CI supplies a disposable X display."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from crown.vault import VaultSession


@unittest.skipUnless(os.environ.get("CROWN_GUI_TEST") == "1", "Requires disposable Tk display")
class DesktopTests(unittest.TestCase):
    def test_widget_workflow_and_idle_clear(self):
        import tkinter as tk
        from crown.desktop import CrownApp
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = CrownApp(root)
        error_patch = patch("crown.desktop.messagebox.showerror", side_effect=AssertionError("Unexpected GUI error"))
        error_patch.start()
        self.addCleanup(error_patch.stop)
        now = [0.0]
        app.session = VaultSession(idle_seconds=10, clock=lambda: now[0])
        with TemporaryDirectory() as directory:
            target = Path(directory) / "disposable.kdbx"
            with patch.object(app, "password", return_value="synthetic master passphrase"):
                app.buttons["New vault"].invoke()
            root.update()
            self.assertTrue(app.view_unlocked)
            app.fields["Title"].set("Disposable example")
            app.fields["Username"].set("fixture username")
            app.generate_button.invoke()
            self.assertEqual(len(app.fields["Password"].get()), 24)
            app.fields["Group"].set("Fixtures")
            app.notes.insert("1.0", "synthetic notes")
            app.apply_button.invoke()
            root.update()
            self.assertEqual(len(app.tree.get_children()), 1)
            with patch.object(app, "destination", return_value=target):
                app.buttons["Save new version"].invoke()
            self.assertTrue(target.is_file())
            self.assertFalse(app.session.dirty)
            # Reading .unlocked can consume the expiration before Tk's timer.
            # The view must still clear all sensitive fields.
            now[0] = 10
            self.assertFalse(app.session.unlocked)
            app.clear_if_expired()
            root.update()
            self.assertFalse(app.view_unlocked)
            self.assertEqual(app.fields["Password"].get(), "")
            self.assertEqual(app.fields["Username"].get(), "")
            self.assertEqual(app.notes.get("1.0", "end-1c"), "")
            self.assertEqual(app.tree.get_children(), ())
            self.assertEqual(str(app.password_input.cget("state")), "disabled")


if __name__ == "__main__":
    unittest.main()
