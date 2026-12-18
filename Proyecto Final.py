import csv
import hashlib
import hmac
import os
import secrets
import sqlite3
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, List, Dict, Tuple


APP_TITLE = "Simulador de Circuitos Eléctricos"
DB_NAME = "circuitos.db"

class CircuitError(Exception):
    """Error general relacionado con la construcción o análisis del circuito."""


class ValidationError(CircuitError):
    """Se lanza cuando un dato eléctrico no cumple las condiciones válidas."""


class AuthenticationError(Exception):
    """Se lanza cuando las credenciales no son válidas."""


class PersistenceError(Exception):
    """Se lanza cuando ocurre un problema al guardar o consultar datos."""

class PasswordManager:
    """Administra el hash seguro de contraseñas con PBKDF2."""

    ITERATIONS = 240_000

    @staticmethod
    def hash_password(password: str) -> Tuple[str, str]:
        if len(password) < 6:
            raise ValidationError("La contraseña debe contener al menos 6 caracteres.")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PasswordManager.ITERATIONS
        )
        return salt.hex(), digest.hex()

    @staticmethod
    def verify(password: str, salt_hex: str, expected_hex: str) -> bool:
        salt = bytes.fromhex(salt_hex)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PasswordManager.ITERATIONS
        )
        return hmac.compare_digest(digest.hex(), expected_hex)


@dataclass
class User:
    """Representa una cuenta de usuario."""

    id: Optional[int]
    username: str
    created_at: str = ""


class UserService:
    """Casos de uso de registro y autenticación."""

    def __init__(self, repository):
        self.repository = repository

    def register(self, username: str, password: str) -> User:
        username = username.strip()
        if len(username) < 3:
            raise ValidationError("El usuario debe tener al menos 3 caracteres.")
        salt, digest = PasswordManager.hash_password(password)
        return self.repository.create_user(username, salt, digest)

    def login(self, username: str, password: str) -> User:
        record = self.repository.get_user_credentials(username.strip())
        if not record:
            raise AuthenticationError("Usuario o contraseña incorrectos.")
        user, salt, digest = record
        if not PasswordManager.verify(password, salt, digest):
            raise AuthenticationError("Usuario o contraseña incorrectos.")
        return user

@dataclass
class ElectricalComponent:
    """Clase base para los componentes eléctricos."""

    id: Optional[int]
    name: str
    component_type: str
    value: float
    unit: str

    def validate(self):
        if not self.name.strip():
            raise ValidationError("El componente necesita un nombre.")
        if self.value <= 0:
            raise ValidationError("El valor debe ser mayor que cero.")

    def description(self) -> str:
        return f"{self.name}: {self.value:g} {self.unit}"


@dataclass
class Resistor(ElectricalComponent):
    """Resistencia ideal expresada en ohmios."""

    tolerance: float = 5.0

    def __post_init__(self):
        self.component_type = "RESISTOR"
        self.unit = "Ω"
        self.validate()
        if not 0 <= self.tolerance <= 100:
            raise ValidationError("La tolerancia debe estar entre 0 y 100 %.")

    @property
    def resistance(self) -> float:
        return self.value

    def color_label(self) -> str:
        return f"R = {self.resistance:g} Ω"


@dataclass
class VoltageSource(ElectricalComponent):
    """Fuente ideal de voltaje continuo."""

    polarity: str = "DC"

    def __post_init__(self):
        self.component_type = "VOLTAGE_SOURCE"
        self.unit = "V"
        self.validate()

    @property
    def voltage(self) -> float:
        return self.value

    def description(self) -> str:
        return f"{self.name}: {self.voltage:g} V ({self.polarity})"


class Circuit:
    """Agregado que contiene los componentes de un circuito."""

    def __init__(self, circuit_id: Optional[int], name: str, owner_id: int):
        self.id = circuit_id
        self.name = name.strip()
        self.owner_id = owner_id
        self.components: List[ElectricalComponent] = []
        if not self.name:
            raise ValidationError("El circuito necesita un nombre.")

    def add_component(self, component: ElectricalComponent):
        component.validate()
        self.components.append(component)

    def remove_component(self, component_id: int):
        before = len(self.components)
        self.components = [c for c in self.components if c.id != component_id]
        if len(self.components) == before:
            raise CircuitError("No se encontró el componente seleccionado.")

    def resistors(self) -> List[Resistor]:
        return [c for c in self.components if isinstance(c, Resistor)]

    def voltage_sources(self) -> List[VoltageSource]:
        return [c for c in self.components if isinstance(c, VoltageSource)]

    def total_resistors(self) -> int:
        return len(self.resistors())

    def total_sources(self) -> int:
        return len(self.voltage_sources())

    def is_empty(self) -> bool:
        return not self.components

    def summary(self) -> str:
        return (
            f"{self.name} | {self.total_resistors()} resistencias | "
            f"{self.total_sources()} fuentes"
        )


class OhmsLaw:
    """Calcula una variable de la ley de Ohm conociendo las otras dos."""

    @staticmethod
    def current(voltage: float, resistance: float) -> float:
        OhmsLaw._positive_resistance(resistance)
        return voltage / resistance

    @staticmethod
    def voltage(current: float, resistance: float) -> float:
        OhmsLaw._positive_resistance(resistance)
        return current * resistance

    @staticmethod
    def resistance(voltage: float, current: float) -> float:
        if current == 0:
            raise ValidationError("La corriente no puede ser cero para calcular R.")
        result = voltage / current
        if result <= 0:
            raise ValidationError("El resultado de resistencia debe ser positivo.")
        return result

    @staticmethod
    def _positive_resistance(resistance: float):
        if resistance <= 0:
            raise ValidationError("La resistencia debe ser mayor que cero.")


class EquivalentResistance:
    """Cálculos de asociaciones resistivas serie y paralelo."""

    @staticmethod
    def series(values: List[float]) -> float:
        EquivalentResistance._validate_values(values)
        return sum(values)

    @staticmethod
    def parallel(values: List[float]) -> float:
        EquivalentResistance._validate_values(values)
        return 1.0 / sum(1.0 / value for value in values)

    @staticmethod
    def _validate_values(values: List[float]):
        if not values:
            raise ValidationError("Agrega al menos una resistencia.")
        if any(value <= 0 for value in values):
            raise ValidationError("Todas las resistencias deben ser positivas.")

    @staticmethod
    def format_result(value: float) -> str:
        return f"{value:.6g} Ω"


class CircuitAnalyzer:
    """Analiza un conjunto resistivo ideal en serie o paralelo."""

    def analyze(self, circuit: Circuit, connection: str) -> Dict[str, float]:
        resistors = circuit.resistors()
        sources = circuit.voltage_sources()
        if not resistors:
            raise ValidationError("El circuito no contiene resistencias.")
        if not sources:
            raise ValidationError("Agrega una fuente de voltaje para analizarlo.")
        values = [r.resistance for r in resistors]
        voltage = sum(source.voltage for source in sources)
        if connection == "Serie":
            req = EquivalentResistance.series(values)
        elif connection == "Paralelo":
            req = EquivalentResistance.parallel(values)
        else:
            raise ValidationError("Selecciona serie o paralelo.")
        current = OhmsLaw.current(voltage, req)
        return {
            "voltage": voltage,
            "resistance": req,
            "current": current,
            "power": voltage * current,
        }

class Database:
    """Abre conexiones SQLite y crea el esquema cuando es necesario."""

    def __init__(self, path: str = DB_NAME):
        self.path = path
        self.initialize()

    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def initialize(self):
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS circuits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS components (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    circuit_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    component_type TEXT NOT NULL,
                    value REAL NOT NULL,
                    unit TEXT NOT NULL,
                    tolerance REAL DEFAULT 5,
                    polarity TEXT DEFAULT 'DC',
                    FOREIGN KEY(circuit_id) REFERENCES circuits(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS calculations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    circuit_id INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    result TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(circuit_id) REFERENCES circuits(id) ON DELETE CASCADE
                );
                """
            )


class UserRepository:
    """Acceso a datos de usuarios."""

    def __init__(self, database: Database):
        self.database = database

    def create_user(self, username: str, salt: str, digest: str) -> User:
        now = datetime.now().isoformat(timespec="seconds")
        try:
            with self.database.connect() as connection:
                cursor = connection.execute(
                    "INSERT INTO users(username,salt,password_hash,created_at) VALUES(?,?,?,?)",
                    (username, salt, digest, now),
                )
                return User(cursor.lastrowid, username, now)
        except sqlite3.IntegrityError as exc:
            raise ValidationError("Ese nombre de usuario ya está registrado.") from exc

    def get_user_credentials(self, username: str):
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT id,username,salt,password_hash,created_at FROM users WHERE username=?",
                (username,),
            ).fetchone()
        if row is None:
            return None
        return User(row["id"], row["username"], row["created_at"]), row["salt"], row["password_hash"]


class CircuitRepository:
    """Guarda circuitos, componentes y resultados."""

    def __init__(self, database: Database):
        self.database = database

    def create(self, owner_id: int, name: str) -> int:
        now = datetime.now().isoformat(timespec="seconds")
        with self.database.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO circuits(owner_id,name,created_at,updated_at) VALUES(?,?,?,?)",
                (owner_id, name, now, now),
            )
            return cursor.lastrowid

    def list_for_user(self, owner_id: int):
        with self.database.connect() as connection:
            return connection.execute(
                "SELECT id,name,created_at,updated_at FROM circuits WHERE owner_id=? ORDER BY updated_at DESC",
                (owner_id,),
            ).fetchall()

    def get(self, circuit_id: int, owner_id: int):
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM circuits WHERE id=? AND owner_id=?",
                (circuit_id, owner_id),
            ).fetchone()
            if row is None:
                return None
            components = connection.execute(
                "SELECT * FROM components WHERE circuit_id=? ORDER BY id",
                (circuit_id,),
            ).fetchall()
        return row, components

    def rename(self, circuit_id: int, owner_id: int, name: str):
        now = datetime.now().isoformat(timespec="seconds")
        with self.database.connect() as connection:
            cursor = connection.execute(
                "UPDATE circuits SET name=?,updated_at=? WHERE id=? AND owner_id=?",
                (name, now, circuit_id, owner_id),
            )
            if cursor.rowcount == 0:
                raise PersistenceError("No se pudo actualizar el circuito.")

    def delete(self, circuit_id: int, owner_id: int):
        with self.database.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM circuits WHERE id=? AND owner_id=?",
                (circuit_id, owner_id),
            )
            if cursor.rowcount == 0:
                raise PersistenceError("No se encontró el circuito.")

    def add_component(self, circuit_id: int, component: ElectricalComponent):
        tolerance = component.tolerance if isinstance(component, Resistor) else 5.0
        polarity = component.polarity if isinstance(component, VoltageSource) else "DC"
        with self.database.connect() as connection:
            connection.execute(
                """INSERT INTO components
                (circuit_id,name,component_type,value,unit,tolerance,polarity)
                VALUES(?,?,?,?,?,?,?)""",
                (circuit_id, component.name, component.component_type,
                 component.value, component.unit, tolerance, polarity),
            )
            connection.execute(
                "UPDATE circuits SET updated_at=? WHERE id=?",
                (datetime.now().isoformat(timespec="seconds"), circuit_id),
            )

    def delete_component(self, component_id: int, circuit_id: int):
        with self.database.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM components WHERE id=? AND circuit_id=?",
                (component_id, circuit_id),
            )
            if cursor.rowcount == 0:
                raise PersistenceError("No se encontró el componente.")

    def save_calculation(self, circuit_id: int, operation: str, result: str):
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO calculations(circuit_id,operation,result,created_at) VALUES(?,?,?,?)",
                (circuit_id, operation, result, datetime.now().isoformat(timespec="seconds")),
            )

    def calculations(self, circuit_id: int):
        with self.database.connect() as connection:
            return connection.execute(
                "SELECT operation,result,created_at FROM calculations WHERE circuit_id=? ORDER BY id DESC",
                (circuit_id,),
            ).fetchall()


class CircuitService:
    """Coordina las reglas de negocio de los circuitos."""

    def __init__(self, repository: CircuitRepository):
        self.repository = repository

    def create_circuit(self, owner_id: int, name: str) -> int:
        if not name.strip():
            raise ValidationError("Escribe un nombre para el circuito.")
        return self.repository.create(owner_id, name.strip())

    def load_circuit(self, circuit_id: int, owner_id: int) -> Circuit:
        data = self.repository.get(circuit_id, owner_id)
        if data is None:
            raise PersistenceError("No se encontró el circuito solicitado.")
        row, components = data
        circuit = Circuit(row["id"], row["name"], owner_id)
        for item in components:
            if item["component_type"] == "RESISTOR":
                component = Resistor(
                    item["id"], item["name"], "RESISTOR",
                    item["value"], "Ω", item["tolerance"]
                )
            else:
                component = VoltageSource(
                    item["id"], item["name"], "VOLTAGE_SOURCE",
                    item["value"], "V", item["polarity"]
                )
            circuit.add_component(component)
        return circuit

    def add_resistor(self, circuit_id: int, name: str, value: float, tolerance: float):
        resistor = Resistor(None, name, "RESISTOR", value, "Ω", tolerance)
        self.repository.add_component(circuit_id, resistor)

    def add_source(self, circuit_id: int, name: str, value: float):
        source = VoltageSource(None, name, "VOLTAGE_SOURCE", value, "V", "DC")
        self.repository.add_component(circuit_id, source)

    def remove_component(self, component_id: int, circuit_id: int):
        self.repository.delete_component(component_id, circuit_id)

    def delete_circuit(self, circuit_id: int, owner_id: int):
        self.repository.delete(circuit_id, owner_id)

class LabeledEntry(ttk.Frame):
    """Campo de entrada con etiqueta."""

    def __init__(self, master, label: str, width: int = 22, **kwargs):
        super().__init__(master, **kwargs)
        self.label = ttk.Label(self, text=label)
        self.label.pack(anchor="w")
        self.variable = tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.variable, width=width)
        self.entry.pack(fill="x", pady=(3, 5))

    def get(self) -> str:
        return self.variable.get().strip()

    def set(self, value: str):
        self.variable.set(value)

    def clear(self):
        self.variable.set("")


class StatusBar(ttk.Frame):
    """Barra inferior de mensajes."""

    def __init__(self, master):
        super().__init__(master)
        self.message = tk.StringVar(value="Listo.")
        ttk.Label(self, textvariable=self.message, anchor="w").pack(fill="x", padx=8, pady=4)

    def show(self, message: str):
        self.message.set(message)


class ScrollableFrame(ttk.Frame):
    """Contenedor desplazable para pantallas pequeñas."""

    def __init__(self, master):
        super().__init__(master)
        self.canvas = tk.Canvas(self, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.window_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y")
        self.inner.bind("<Configure>", self._update_region)
        self.canvas.bind("<Configure>", self._resize_inner)

    def _update_region(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _resize_inner(self, event):
        self.canvas.itemconfigure(self.window_id, width=event.width)


class BasePage(ttk.Frame):
    """Clase base de las páginas de la aplicación."""

    def __init__(self, master, app):
        super().__init__(master, padding=12)
        self.app = app

    def heading(self, title: str, subtitle: str = ""):
        ttk.Label(self, text=title, style="Title.TLabel").pack(anchor="w")
        if subtitle:
            ttk.Label(self, text=subtitle, style="Subtitle.TLabel").pack(anchor="w", pady=(2, 12))

class LoginPage(BasePage):
    """Pantalla de acceso y registro."""

    def __init__(self, master, app):
        super().__init__(master, app)
        self.heading("Simulador de circuitos", "Inicia sesión o crea una cuenta para guardar tus proyectos.")
        panel = ttk.LabelFrame(self, text="Acceso", padding=18)
        panel.pack(anchor="center", pady=35)
        self.username = LabeledEntry(panel, "Usuario")
        self.username.pack(fill="x", pady=5)
        self.password = LabeledEntry(panel, "Contraseña")
        self.password.entry.configure(show="•")
        self.password.pack(fill="x", pady=5)
        buttons = ttk.Frame(panel)
        buttons.pack(fill="x", pady=(10, 0))
        ttk.Button(buttons, text="Iniciar sesión", command=self.login).pack(fill="x", pady=3)
        ttk.Button(buttons, text="Crear cuenta", command=self.register).pack(fill="x", pady=3)
        ttk.Label(
            panel, text="La contraseña se almacena mediante hash; no se guarda en texto plano.",
            wraplength=300
        ).pack(pady=(12, 0))

    def login(self):
        try:
            user = self.app.user_service.login(self.username.get(), self.password.get())
            self.app.set_user(user)
        except (ValidationError, AuthenticationError) as exc:
            messagebox.showerror("Acceso", str(exc))

    def register(self):
        try:
            user = self.app.user_service.register(self.username.get(), self.password.get())
            messagebox.showinfo("Cuenta creada", "Tu cuenta se creó correctamente. Ya puedes iniciar sesión.")
            self.password.clear()
        except ValidationError as exc:
            messagebox.showerror("Registro", str(exc))

class DashboardPage(BasePage):
    """Panel principal con lista de circuitos guardados."""

    def __init__(self, master, app):
        super().__init__(master, app)
        self.heading("Mis circuitos", "Crea, abre y administra tus circuitos eléctricos.")
        toolbar = ttk.Frame(self)
        toolbar.pack(fill="x", pady=(0, 10))
        ttk.Button(toolbar, text="Nuevo circuito", command=self.create).pack(side="left")
        ttk.Button(toolbar, text="Abrir seleccionado", command=self.open_selected).pack(side="left", padx=5)
        ttk.Button(toolbar, text="Eliminar", command=self.delete_selected).pack(side="left")
        ttk.Button(toolbar, text="Cerrar sesión", command=self.app.logout).pack(side="right")
        self.tree = ttk.Treeview(self, columns=("name", "created", "updated"), show="headings", height=12)
        for column, title, width in [
            ("name", "Nombre", 250), ("created", "Creado", 160), ("updated", "Actualizado", 160)
        ]:
            self.tree.heading(column, text=title)
            self.tree.column(column, width=width)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _event: self.open_selected())
        self.refresh()

    def refresh(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        if not self.app.current_user:
            return
        rows = self.app.circuit_repository.list_for_user(self.app.current_user.id)
        for row in rows:
            self.tree.insert("", "end", iid=str(row["id"]),
                             values=(row["name"], row["created_at"], row["updated_at"]))

    def selected_id(self):
        selection = self.tree.selection()
        return int(selection[0]) if selection else None

    def create(self):
        name = self.app.ask_text("Nuevo circuito", "Nombre del circuito:")
        if not name:
            return
        try:
            circuit_id = self.app.circuit_service.create_circuit(self.app.current_user.id, name)
            self.app.open_editor(circuit_id)
        except (ValidationError, PersistenceError) as exc:
            messagebox.showerror("Circuito", str(exc))

    def open_selected(self):
        circuit_id = self.selected_id()
        if circuit_id is None:
            messagebox.showwarning("Selecciona", "Selecciona un circuito.")
            return
        self.app.open_editor(circuit_id)

    def delete_selected(self):
        circuit_id = self.selected_id()
        if circuit_id is None:
            messagebox.showwarning("Selecciona", "Selecciona un circuito.")
            return
        if messagebox.askyesno("Confirmar", "¿Eliminar el circuito y sus componentes?"):
            try:
                self.app.circuit_service.delete_circuit(circuit_id, self.app.current_user.id)
                self.refresh()
            except PersistenceError as exc:
                messagebox.showerror("Error", str(exc))

class ComponentForm(ttk.LabelFrame):
    """Formulario para agregar resistencias y fuentes."""

    def __init__(self, master, editor):
        super().__init__(master, text="Agregar componente", padding=10)
        self.editor = editor
        self.kind = tk.StringVar(value="Resistencia")
        ttk.Label(self, text="Tipo").grid(row=0, column=0, sticky="w")
        ttk.Combobox(self, textvariable=self.kind, values=("Resistencia", "Fuente de voltaje"),
                     state="readonly", width=20).grid(row=0, column=1, padx=5, pady=3)
        self.name = tk.StringVar()
        self.value = tk.StringVar()
        self.tolerance = tk.StringVar(value="5")
        ttk.Label(self, text="Nombre").grid(row=1, column=0, sticky="w")
        ttk.Entry(self, textvariable=self.name, width=23).grid(row=1, column=1, padx=5, pady=3)
        ttk.Label(self, text="Valor (Ω o V)").grid(row=2, column=0, sticky="w")
        ttk.Entry(self, textvariable=self.value, width=23).grid(row=2, column=1, padx=5, pady=3)
        ttk.Label(self, text="Tolerancia (%)").grid(row=3, column=0, sticky="w")
        ttk.Entry(self, textvariable=self.tolerance, width=23).grid(row=3, column=1, padx=5, pady=3)
        ttk.Button(self, text="Agregar", command=self.add).grid(row=4, column=0, columnspan=2,
                                                                sticky="ew", pady=(7, 0))

    def add(self):
        try:
            name = self.name.get().strip()
            value = float(self.value.get())
            if self.kind.get() == "Resistencia":
                tolerance = float(self.tolerance.get())
                self.editor.app.circuit_service.add_resistor(
                    self.editor.circuit.id, name, value, tolerance
                )
            else:
                self.editor.app.circuit_service.add_source(self.editor.circuit.id, name, value)
            self.name.set("")
            self.value.set("")
            self.editor.reload()
            self.editor.app.status.show("Componente agregado y guardado.")
        except ValueError:
            messagebox.showerror("Dato inválido", "Escribe un valor numérico.")
        except (ValidationError, PersistenceError) as exc:
            messagebox.showerror("Componente", str(exc))


class ComponentTable(ttk.LabelFrame):
    """Tabla de componentes del circuito."""

    def __init__(self, master, editor):
        super().__init__(master, text="Componentes del circuito", padding=8)
        self.editor = editor
        self.tree = ttk.Treeview(self, columns=("type", "name", "value", "unit"), show="headings", height=8)
        definitions = [
            ("type", "Tipo", 125), ("name", "Nombre", 150),
            ("value", "Valor", 110), ("unit", "Unidad", 70)
        ]
        for key, title, width in definitions:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width)
        self.tree.pack(fill="both", expand=True)
        ttk.Button(self, text="Eliminar componente seleccionado",
                   command=self.remove_selected).pack(anchor="e", pady=(7, 0))

    def refresh(self, circuit: Circuit):
        for item in self.tree.get_children():
            self.tree.delete(item)
        for component in circuit.components:
            label = "Resistencia" if isinstance(component, Resistor) else "Fuente"
            self.tree.insert("", "end", iid=str(component.id),
                             values=(label, component.name, f"{component.value:g}", component.unit))

    def remove_selected(self):
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Selecciona", "Selecciona un componente.")
            return
        component_id = int(selection[0])
        if messagebox.askyesno("Confirmar", "¿Eliminar este componente?"):
            try:
                self.editor.app.circuit_service.remove_component(component_id, self.editor.circuit.id)
                self.editor.reload()
            except PersistenceError as exc:
                messagebox.showerror("Error", str(exc))


class CircuitSketch(ttk.LabelFrame):
    """Representación esquemática simplificada del circuito."""

    def __init__(self, master):
        super().__init__(master, text="Vista esquemática", padding=5)
        self.canvas = tk.Canvas(self, height=135, background="white", highlightthickness=0)
        self.canvas.pack(fill="x", expand=True)

    def draw(self, circuit: Circuit):
        self.canvas.delete("all")
        width = max(self.canvas.winfo_width(), 450)
        y = 65
        self.canvas.create_line(25, y, width - 25, y, fill="#444", width=2)
        self.canvas.create_line(25, y, 25, y + 28, fill="#444", width=2)
        self.canvas.create_line(width - 25, y, width - 25, y + 28, fill="#444", width=2)
        resistors = circuit.resistors()
        sources = circuit.voltage_sources()
        x = 55
        for resistor in resistors[:5]:
            self.canvas.create_line(x, y, x + 10, y, fill="#444", width=2)
            self.canvas.create_rectangle(x + 10, y - 12, x + 55, y + 12,
                                         outline="#1d5f91", width=2)
            self.canvas.create_line(x + 55, y, x + 68, y, fill="#444", width=2)
            self.canvas.create_text(x + 32, y - 23, text=resistor.name, font=("Arial", 8))
            x += 78
            if x > width - 100:
                break
        self.canvas.create_line(width - 25, y + 28, width - 25, y + 48, fill="#444", width=2)
        self.canvas.create_line(25, y + 28, 25, y + 48, fill="#444", width=2)
        self.canvas.create_line(25, y + 48, width - 25, y + 48, fill="#444", width=2)
        self.canvas.create_line(25, y + 48, 25, y + 28, fill="#444", width=2)
        self.canvas.create_line(25, y + 48, width - 25, y + 48, fill="#444", width=2)
        self.canvas.create_text(width / 2, 112,
                                text=f"{len(resistors)} resistencia(s) · {len(sources)} fuente(s)",
                                fill="#333")


class CircuitEditorPage(BasePage):
    """Página de edición y análisis de un circuito."""

    def __init__(self, master, app, circuit_id: int):
        super().__init__(master, app)
        self.circuit_id = circuit_id
        self.circuit = self.app.circuit_service.load_circuit(
            circuit_id, self.app.current_user.id
        )
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Button(top, text="← Mis circuitos", command=self.app.show_dashboard).pack(side="left")
        ttk.Label(top, text=self.circuit.name, style="Title.TLabel").pack(side="left", padx=12)
        body = ttk.Frame(self)
        body.pack(fill="both", expand=True, pady=10)
        left = ttk.Frame(body)
        left.pack(side="left", fill="y", padx=(0, 10))
        self.form = ComponentForm(left, self)
        self.form.pack(fill="x", pady=(0, 10))
        self.analysis = AnalysisPanel(left, self)
        self.analysis.pack(fill="x")
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)
        self.table = ComponentTable(right, self)
        self.table.pack(fill="both", expand=True)
        self.sketch = CircuitSketch(right)
        self.sketch.pack(fill="x", pady=8)
        self.history = CalculationHistory(right, self)
        self.history.pack(fill="both", expand=True)
        self.reload()

    def reload(self):
        self.circuit = self.app.circuit_service.load_circuit(
            self.circuit_id, self.app.current_user.id
        )
        self.table.refresh(self.circuit)
        self.sketch.draw(self.circuit)
        self.history.refresh()

class AnalysisPanel(ttk.LabelFrame):
    """Calculadora de equivalentes y análisis de circuito."""

    def __init__(self, master, editor):
        super().__init__(master, text="Análisis del circuito", padding=10)
        self.editor = editor
        self.connection = tk.StringVar(value="Serie")
        ttk.Label(self, text="Asociación de resistencias").pack(anchor="w")
        ttk.Combobox(self, textvariable=self.connection, values=("Serie", "Paralelo"),
                     state="readonly").pack(fill="x", pady=4)
        ttk.Button(self, text="Calcular circuito", command=self.analyze).pack(fill="x", pady=3)
        ttk.Button(self, text="Solo resistencia equivalente", command=self.equivalent).pack(fill="x", pady=3)
        ttk.Button(self, text="Exportar componentes CSV", command=self.export).pack(fill="x", pady=3)
        self.result = tk.StringVar(value="Los resultados aparecerán aquí.")
        ttk.Label(self, textvariable=self.result, wraplength=260, justify="left").pack(anchor="w", pady=8)

    def equivalent(self):
        try:
            values = [r.resistance for r in self.editor.circuit.resistors()]
            if self.connection.get() == "Serie":
                req = EquivalentResistance.series(values)
            else:
                req = EquivalentResistance.parallel(values)
            text = f"R equivalente ({self.connection.get().lower()}): {req:.6g} Ω"
            self.result.set(text)
            self.editor.app.circuit_repository.save_calculation(
                self.editor.circuit.id, "Resistencia equivalente", text
            )
            self.editor.history.refresh()
        except ValidationError as exc:
            messagebox.showerror("Cálculo", str(exc))

    def analyze(self):
        try:
            result = CircuitAnalyzer().analyze(self.editor.circuit, self.connection.get())
            text = (
                f"Conexión: {self.connection.get()}\n"
                f"Voltaje total: {result['voltage']:.6g} V\n"
                f"Resistencia equivalente: {result['resistance']:.6g} Ω\n"
                f"Corriente total: {result['current']:.6g} A\n"
                f"Potencia total: {result['power']:.6g} W"
            )
            self.result.set(text)
            self.editor.app.circuit_repository.save_calculation(
                self.editor.circuit.id, "Análisis " + self.connection.get(), text
            )
            self.editor.history.refresh()
        except ValidationError as exc:
            messagebox.showerror("Análisis", str(exc))

    def export(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile="componentes_circuito.csv"
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.writer(file)
                writer.writerow(["Tipo", "Nombre", "Valor", "Unidad"])
                for component in self.editor.circuit.components:
                    writer.writerow([
                        component.component_type, component.name,
                        component.value, component.unit
                    ])
            messagebox.showinfo("Exportación", "Archivo CSV exportado correctamente.")
        except OSError as exc:
            messagebox.showerror("Exportación", str(exc))


class OhmsLawPage(BasePage):
    """Calculadora independiente de la ley de Ohm."""

    def __init__(self, master, app):
        super().__init__(master, app)
        self.heading("Ley de Ohm", "Calcula voltaje, corriente o resistencia con dos valores conocidos.")
        panel = ttk.LabelFrame(self, text="Calculadora", padding=15)
        panel.pack(anchor="nw", fill="x")
        self.mode = tk.StringVar(value="Calcular corriente")
        ttk.Label(panel, text="¿Qué variable deseas calcular?").grid(row=0, column=0, sticky="w")
        ttk.Combobox(panel, textvariable=self.mode,
                     values=("Calcular corriente", "Calcular voltaje", "Calcular resistencia"),
                     state="readonly", width=25).grid(row=0, column=1, padx=8, pady=5)
        self.voltage = tk.StringVar()
        self.current = tk.StringVar()
        self.resistance = tk.StringVar()
        self._field(panel, "Voltaje (V)", self.voltage, 1)
        self._field(panel, "Corriente (A)", self.current, 2)
        self._field(panel, "Resistencia (Ω)", self.resistance, 3)
        ttk.Button(panel, text="Calcular", command=self.calculate).grid(
            row=4, column=0, columnspan=2, sticky="ew", pady=8
        )
        self.output = tk.StringVar(value="Resultado: —")
        ttk.Label(panel, textvariable=self.output, style="Result.TLabel").grid(
            row=5, column=0, columnspan=2, sticky="w", pady=8
        )
        ttk.Label(self, text="Relación fundamental: V = I × R",
                  font=("Arial", 12, "bold")).pack(anchor="w", pady=15)

    @staticmethod
    def _field(parent, label, variable, row):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4)
        ttk.Entry(parent, textvariable=variable, width=28).grid(row=row, column=1, padx=8, pady=4)

    def calculate(self):
        try:
            mode = self.mode.get()
            if mode == "Calcular corriente":
                result = OhmsLaw.current(float(self.voltage.get()), float(self.resistance.get()))
                text = f"Corriente = {result:.6g} A"
            elif mode == "Calcular voltaje":
                result = OhmsLaw.voltage(float(self.current.get()), float(self.resistance.get()))
                text = f"Voltaje = {result:.6g} V"
            else:
                result = OhmsLaw.resistance(float(self.voltage.get()), float(self.current.get()))
                text = f"Resistencia = {result:.6g} Ω"
            self.output.set(text)
        except ValueError:
            messagebox.showerror("Dato inválido", "Completa los dos campos requeridos con números.")
        except ValidationError as exc:
            messagebox.showerror("Cálculo", str(exc))


class CalculationHistory(ttk.LabelFrame):
    """Muestra los cálculos que se han guardado para el circuito."""

    def __init__(self, master, editor):
        super().__init__(master, text="Historial de cálculos", padding=7)
        self.editor = editor
        self.tree = ttk.Treeview(self, columns=("operation", "date"), show="headings", height=4)
        self.tree.heading("operation", text="Operación")
        self.tree.heading("date", text="Fecha")
        self.tree.column("operation", width=220)
        self.tree.column("date", width=150)
        self.tree.pack(fill="both", expand=True)

    def refresh(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        rows = self.editor.app.circuit_repository.calculations(self.editor.circuit.id)
        for index, row in enumerate(rows):
            self.tree.insert("", "end", iid=str(index),
                             values=(row["operation"], row["created_at"]))

class CircuitSimulatorApp(tk.Tk):
    """Ventana principal, composición de servicios y navegación."""

    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1120x760")
        self.minsize(900, 620)
        self.configure(background="#f2f5f8")
        self.database = Database()
        self.user_repository = UserRepository(self.database)
        self.user_service = UserService(self.user_repository)
        self.circuit_repository = CircuitRepository(self.database)
        self.circuit_service = CircuitService(self.circuit_repository)
        self.current_user: Optional[User] = None
        self.current_page = None
        self._configure_styles()
        self.container = ttk.Frame(self, padding=8)
        self.container.pack(fill="both", expand=True)
        self.status = StatusBar(self)
        self.status.pack(side="bottom", fill="x")
        self.show_login()

    def _configure_styles(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Arial", 19, "bold"), foreground="#163b5c")
        style.configure("Subtitle.TLabel", font=("Arial", 10), foreground="#526575")
        style.configure("Result.TLabel", font=("Arial", 12, "bold"), foreground="#155b38")
        style.configure("Treeview", rowheight=25)
        style.configure("TLabelframe.Label", font=("Arial", 10, "bold"))

    def clear_page(self):
        if self.current_page is not None:
            self.current_page.destroy()
            self.current_page = None

    def show_login(self):
        self.clear_page()
        self.current_page = LoginPage(self.container, self)
        self.current_page.pack(fill="both", expand=True)

    def set_user(self, user: User):
        self.current_user = user
        self.show_dashboard()
        self.status.show(f"Sesión iniciada: {user.username}")

    def logout(self):
        self.current_user = None
        self.show_login()
        self.status.show("Sesión cerrada.")

    def show_dashboard(self):
        self.clear_page()
        self.current_page = DashboardPage(self.container, self)
        self.current_page.pack(fill="both", expand=True)

    def open_editor(self, circuit_id: int):
        self.clear_page()
        self.current_page = CircuitEditorPage(self.container, self, circuit_id)
        self.current_page.pack(fill="both", expand=True)

    def show_ohms_law(self):
        self.clear_page()
        self.current_page = OhmsLawPage(self.container, self)
        self.current_page.pack(fill="both", expand=True)

    def ask_text(self, title: str, prompt: str) -> Optional[str]:
        dialog = tk.Toplevel(self)
        dialog.title(title)
        dialog.transient(self)
        dialog.grab_set()
        dialog.resizable(False, False)
        ttk.Label(dialog, text=prompt).pack(padx=15, pady=(15, 5))
        variable = tk.StringVar()
        entry = ttk.Entry(dialog, textvariable=variable, width=35)
        entry.pack(padx=15, pady=5)
        entry.focus_set()
        result = {"value": None}

        def accept():
            result["value"] = variable.get().strip()
            dialog.destroy()

        def cancel():
            dialog.destroy()

        buttons = ttk.Frame(dialog)
        buttons.pack(fill="x", padx=15, pady=12)
        ttk.Button(buttons, text="Aceptar", command=accept).pack(side="left", expand=True, fill="x")
        ttk.Button(buttons, text="Cancelar", command=cancel).pack(side="left", expand=True, fill="x", padx=5)
        self.wait_window(dialog)
        return result["value"]

    def run(self):
        self.mainloop()

def main():
    """Punto de entrada del programa."""
    app = CircuitSimulatorApp()
    app.run()


if __name__ == "__main__":
    main()