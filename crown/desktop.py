"""Crown desktop preview. Run only with disposable synthetic data."""
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from pathlib import Path

from .migration import migrate, MigrationError
from .vault import EntryData, VaultError, VaultSession, generate_password

EMPTY = EntryData("", "", "", "", "", "")


class CrownApp:
    def __init__(self, root):
        self.root = root
        self.session = VaultSession()
        self.selected = None
        self.loaded = EMPTY
        self.refreshing = False
        self.view_unlocked = False
        root.title("Crown | Local vault preview")
        root.geometry("1000x690")
        root.minsize(760, 540)
        shell = ttk.Frame(root, padding=14)
        shell.pack(fill="both", expand=True)
        ttk.Label(shell, text="♛ Crown", font=("TkDefaultFont", 22, "bold")).pack(anchor="w")
        ttk.Label(shell, text="DEVELOPMENT PREVIEW — synthetic data only. Idle lock discards unsaved changes.").pack(anchor="w", pady=(2, 12))
        toolbar = ttk.Frame(shell)
        toolbar.pack(fill="x")
        self.buttons = {}
        for label, action in [
            ("New vault", self.new_vault), ("Open KDBX", self.open_vault),
            ("Import LastPass CSV", self.import_vault), ("Save new version", self.save_version),
            ("Lock", self.lock),
        ]:
            button = ttk.Button(toolbar, text=label, command=lambda action=action: self.run(action))
            button.pack(side="left", padx=(0, 5))
            self.buttons[label] = button
        self.status = tk.StringVar(value="Locked. Create or open a disposable vault.")
        ttk.Label(shell, textvariable=self.status, wraplength=920).pack(fill="x", pady=10)
        paned = ttk.Panedwindow(shell, orient="horizontal")
        paned.pack(fill="both", expand=True)
        left = ttk.Frame(paned, padding=(0, 0, 8, 0))
        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(left, weight=1)
        paned.add(right, weight=1)
        self.search = tk.StringVar()
        ttk.Label(left, text="Search titles, usernames, URLs and groups").pack(anchor="w")
        self.search_entry = ttk.Entry(left, textvariable=self.search)
        self.search_entry.pack(fill="x", pady=5)
        self.search.trace_add("write", lambda *_: self.run(self.refresh))
        self.tree = ttk.Treeview(left, columns=("title", "group"), show="headings", selectmode="browse")
        self.tree.heading("title", text="Title")
        self.tree.heading("group", text="Group")
        self.tree.column("title", width=180)
        self.tree.column("group", width=100)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda _: self.run(self.select))
        self.new_button = ttk.Button(left, text="New entry", command=lambda: self.run(self.new_entry))
        self.new_button.pack(fill="x", pady=7)
        self.fields = {}
        self.inputs = []
        for label in ("Title", "Username", "Password", "URL", "Group"):
            ttk.Label(right, text=label).pack(anchor="w")
            var = tk.StringVar()
            entry = ttk.Entry(right, textvariable=var, show="*" if label == "Password" else "")
            entry.pack(fill="x", pady=(2, 5))
            self.fields[label] = var
            self.inputs.append(entry)
        self.password_input = self.inputs[2]
        password_actions = ttk.Frame(right)
        password_actions.pack(fill="x")
        self.reveal = tk.BooleanVar(value=False)
        self.reveal_box = ttk.Checkbutton(password_actions, text="Reveal password", variable=self.reveal,
                                         command=lambda: self.password_input.configure(show="" if self.reveal.get() else "*"))
        self.reveal_box.pack(side="left")
        self.generate_button = ttk.Button(password_actions, text="Generate strong password",
                                          command=lambda: self.run(self.generate))
        self.generate_button.pack(side="right")
        ttk.Label(right, text="Notes").pack(anchor="w", pady=(10, 0))
        self.notes = tk.Text(right, height=6, wrap="word")
        self.notes.pack(fill="both", expand=True, pady=(2, 7))
        actions = ttk.Frame(right)
        actions.pack(fill="x")
        self.apply_button = ttk.Button(actions, text="Apply entry", command=lambda: self.run(self.apply))
        self.apply_button.pack(side="left")
        self.reset_button = ttk.Button(actions, text="Reset form", command=lambda: self.run(self.reset_form))
        self.reset_button.pack(side="left", padx=5)
        self.remove_button = ttk.Button(actions, text="Remove entry", command=lambda: self.run(self.remove))
        self.remove_button.pack(side="right")
        root.bind_all("<KeyPress>", self.activity, add="+")
        root.bind_all("<ButtonPress>", self.activity, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.set_locked_view()
        root.after(1000, self.tick)

    def run(self, action):
        # Check elapsed time before any operation, including actions reached by
        # keyboard or after blocking native file dialogs.
        self.clear_if_expired()
        try:
            action()
        except (VaultError, MigrationError) as exc:
            self.clear_if_expired()
            messagebox.showerror("Crown", str(exc), parent=self.root)
        except Exception:
            self.clear_if_expired()
            messagebox.showerror("Crown", "Operation could not complete.", parent=self.root)

    def clear_if_expired(self):
        if self.view_unlocked and not self.session.unlocked:
            self.set_locked_view("Vault locked after inactivity; unsaved changes discarded.")

    def activity(self, _event):
        self.clear_if_expired()
        self.session.touch()

    def tick(self):
        self.clear_if_expired()
        self.root.after(1000, self.tick)

    def _set_controls(self, enabled):
        state = "normal" if enabled else "disabled"
        for control in [*self.inputs, self.notes, self.search_entry, self.new_button,
                        self.generate_button, self.reveal_box, self.apply_button,
                        self.reset_button, self.remove_button, self.buttons["Save new version"],
                        self.buttons["Lock"]]:
            control.configure(state=state)

    def set_locked_view(self, message="Vault locked."):
        self.view_unlocked = False
        self.refreshing = True
        try:
            self._set_controls(True)
            self.search.set("")
            self.tree.delete(*self.tree.get_children())
            self.show_form(EMPTY)
            self.selected = None
            self._set_controls(False)
        finally:
            self.refreshing = False
        self.status.set(message)

    def show_form(self, data):
        self.loaded = data
        self.reveal.set(False)
        self.password_input.configure(show="*")
        for label, value in zip(("Title", "Username", "Password", "URL", "Group"),
                                (data.title, data.username, data.password, data.url, data.group)):
            self.fields[label].set(value)
        self.notes.delete("1.0", "end")
        self.notes.insert("1.0", data.notes)

    def current_form(self):
        return EntryData(self.fields["Title"].get(), self.fields["Username"].get(),
                         self.fields["Password"].get(), self.fields["URL"].get(),
                         self.notes.get("1.0", "end-1c"), self.fields["Group"].get())

    def has_draft(self):
        return self.session.unlocked and self.current_form() != self.loaded

    def confirm_discard(self):
        return not (self.session.dirty or self.has_draft()) or messagebox.askyesno(
            "Discard unsaved changes?", "Unsaved changes will be discarded. Existing files are untouched.",
            parent=self.root)

    def begin_new_session(self):
        if not self.confirm_discard():
            return False
        self.session.lock()
        self.set_locked_view()
        return True

    def password(self, new=False):
        value = simpledialog.askstring("Crown", "New vault passphrase:" if new else "Vault passphrase:",
                                       show="*", parent=self.root)
        if value is not None and new:
            again = simpledialog.askstring("Crown", "Repeat passphrase:", show="*", parent=self.root)
            if again is None:
                return None
            if value != again:
                raise VaultError("Passphrases do not match.")
        return value

    def destination(self):
        result = filedialog.asksaveasfilename(parent=self.root, title="Choose a NEW KDBX file",
                                              defaultextension=".kdbx", filetypes=[("KDBX vault", "*.kdbx")])
        return Path(result) if result else None

    def opened(self, status):
        self.view_unlocked = True
        self._set_controls(True)
        self.selected = None
        self.show_form(EMPTY)
        self.refresh()
        self.status.set(status)

    def new_vault(self):
        if self.begin_new_session():
            password = self.password(new=True)
            if password is not None:
                self.session.create(password)
                self.opened("New unlocked vault. Add entries, then save to a new encrypted file.")

    def open_vault(self):
        path = filedialog.askopenfilename(parent=self.root, filetypes=[("KDBX vault", "*.kdbx")])
        if path and self.begin_new_session():
            password = self.password()
            if password is not None:
                self.session.open(Path(path), password)
                self.opened("Unlocked. Original vault is unchanged. Save edits as a new version.")

    def import_vault(self):
        path = filedialog.askopenfilename(parent=self.root, filetypes=[("LastPass CSV", "*.csv")])
        if not path or not self.begin_new_session():
            return
        if not messagebox.askyesno("Synthetic import only", "Use only disposable test CSV data. Your source is not modified.",
                                   parent=self.root):
            return
        dest = self.destination()
        if dest is None:
            return
        password = self.password(new=True)
        if password is not None:
            count = migrate(Path(path), dest, password)
            self.session.open(dest, password)
            self.opened(f"Imported and verified {count} records. Source CSV was not modified.")

    def refresh(self):
        if self.refreshing or not self.session.unlocked:
            return
        self.refreshing = True
        try:
            self.tree.delete(*self.tree.get_children())
            for row in self.session.list_entries(self.search.get()):
                self.tree.insert("", "end", iid=row.id, values=(row.title, row.group))
            if self.selected and self.tree.exists(self.selected):
                self.tree.selection_set(self.selected)
        finally:
            self.refreshing = False

    def select(self):
        if self.refreshing or not self.session.unlocked:
            return
        selection = self.tree.selection()
        if not selection or selection[0] == self.selected:
            return
        if self.has_draft() and not messagebox.askyesno("Discard form edits?", "Switch without applying this form?",
                                                        parent=self.root):
            self.refresh()
            return
        self.selected = selection[0]
        self.show_form(self.session.get_entry(self.selected))

    def new_entry(self):
        if self.has_draft() and not messagebox.askyesno("Discard form edits?", "Start a blank entry?",
                                                        parent=self.root):
            return
        self.selected = None
        self.show_form(EMPTY)
        self.refresh()

    def reset_form(self):
        self.show_form(self.loaded)

    def generate(self):
        self.fields["Password"].set(generate_password())

    def apply(self):
        data = self.current_form()
        if self.selected is None:
            self.selected = self.session.add(data)
        else:
            self.session.edit(self.selected, data)
        self.show_form(data)
        self.refresh()
        self.status.set("Entry applied in memory. Save a new encrypted version to keep changes.")

    def remove(self):
        if self.selected is None:
            return
        if messagebox.askyesno("Remove entry?", "Remove it from the working copy? The source remains unchanged.",
                               parent=self.root):
            self.session.remove(self.selected)
            self.selected = None
            self.show_form(EMPTY)
            self.refresh()
            self.status.set("Entry removed from the working copy. Save a new version to keep changes.")

    def save_version(self):
        if self.has_draft():
            raise VaultError("Apply or reset your form edits before saving the vault.")
        destination = self.destination()
        if destination is not None:
            self.session.save_new_version(destination)
            self.status.set("New encrypted version independently reopened and verified. Previous files remain unchanged.")

    def lock(self):
        if self.confirm_discard():
            self.session.lock()
            self.set_locked_view()

    def close(self):
        if self.confirm_discard():
            self.session.lock()
            self.root.destroy()


def main():
    root = tk.Tk()
    CrownApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
