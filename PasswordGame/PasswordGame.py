# 張り切っていこう！ (Harikitte ikou!)
# Cazador de Contraseñas - Proyecto Final POO
# Kevyn al fallo
# Para este código, dividí todo en 7 bloques bien marcados para que sea súper fácil de leer,
# mantener y explicar en la sustentación.

# ==============================================================================
# BLOQUE 1: IMPORTACIONES Y CONFIGURACIONES INICIALES
# ==============================================================================
import random
import string
import tkinter as tk
from tkinter import messagebox
from abc import ABC, abstractmethod


# ==============================================================================
# BLOQUE 2: EXCEPCIONES PERSONALIZADAS (Nuestro sistema de alarmas propio)
# ==============================================================================
class ErrorCazador(Exception):
    """
    Clase base para todas las excepciones personalizadas del juego.
    Encapsula un código identificador y si el error acumula advertencias (strikes).
    """
    def __init__(self, mensaje: str, codigo: str = "ERR_GENERAL", suma_aviso: bool = True):
        super().__init__(mensaje)
        self.mensaje = mensaje
        self.codigo = codigo
        self.suma_aviso = suma_aviso

    def __str__(self) -> str:
        # Formato limpio para mostrar el código de error junto al mensaje
        return f"[{self.codigo}] {self.mensaje}"


class DatoNoNumericoError(ErrorCazador):
    """Se lanza cuando la entrada de longitud no puede convertirse a entero (ej. letras o símbolos)."""
    def __init__(self, mensaje: str = "Debes ingresar un valor numérico entero para la longitud."):
        super().__init__(mensaje, codigo="ERR_TIPO_DATO", suma_aviso=False)


class ContrasenaVaciaError(ErrorCazador):
    """Se lanza cuando el campo de longitud se envía vacío (incumple tipo y mínimo)."""
    def __init__(self, mensaje: str = "La longitud no puede estar vacía."):
        super().__init__(mensaje, codigo="ERR_VACIO", suma_aviso=True)


class LongitudInvalidaError(ErrorCazador):
    """Se lanza cuando la longitud numérica está fuera del rango permitido (8 a 32)."""
    def __init__(self, mensaje: str = "La longitud permitida debe estar entre 8 y 32 caracteres."):
        super().__init__(mensaje, codigo="ERR_LONGITUD", suma_aviso=True)


class ContrasenaInvalidaError(ErrorCazador):
    """Se lanza cuando faltan requisitos básicos, hay 4-5 repeticiones o falla en duelo."""
    def __init__(self, mensaje: str = "La contraseña no cumple los estándares de seguridad."):
        super().__init__(mensaje, codigo="ERR_SEGURIDAD", suma_aviso=True)


class ColapsoCriptograficoError(ErrorCazador):
    """Se lanza cuando la clave generada supera el límite crítico (6+ repeticiones)."""
    def __init__(self, mensaje: str = "Colapso por exceso de caracteres repetidos."):
        super().__init__(mensaje, codigo="ERR_COLAPSO", suma_aviso=False)


class ContrasenaDesgastadaError(ErrorCazador):
    """Se lanza cuando una clave reutilizada se quiebra en el volado 50/50."""
    def __init__(self, mensaje: str = "El filo de la contraseña reutilizada se ha quebrado."):
        super().__init__(mensaje, codigo="ERR_DESGASTE", suma_aviso=False)


# ==============================================================================
# BLOQUE 3: CLASE CONTRASENA (Generación, Encapsulamiento y Escáner)
# ==============================================================================
"""Este bloque gestiona la generación de contraseñas, sus contadores y evalúa su seguridad."""


class Contrasena:
    # Caracteres permitidos para la generación de contraseñas
    MAYUSCULAS = string.ascii_uppercase
    MINUSCULAS = string.ascii_lowercase
    NUMEROS = string.digits
    ESPECIALES = "¿ ¡?=)(/¨*+-%&$#!."

    def __init__(self, texto: str = ""):
        # Atributo privado (__texto) para aplicar encapsulamiento real
        self.__texto = texto
        self.repeticiones = 0
        self.poder = 0

    @property
    def texto(self) -> str:
        """Devuelve el texto de la contraseña aplicando encapsulamiento por seguridad."""
        return self.__texto

    def generar_aleatoria(self, longitud: int) -> str:
        """Para generar una clave aleatoria asegurando al menos 1 carácter de cada tipo."""
        obligatorios = [
            random.choice(self.MAYUSCULAS),
            random.choice(self.MINUSCULAS),
            random.choice(self.NUMEROS),
            random.choice(self.ESPECIALES),
        ]
        # Este trocito define el pool completo de caracteres y genera los restantes aleatorios
        pool_completo = self.MAYUSCULAS + self.MINUSCULAS + self.NUMEROS + self.ESPECIALES
        # Le restamos 4 a la longitud porque ya elegimos los 4 obligatorios arriba
        restantes = random.choices(pool_completo, k=longitud - 4)

        # Mezclamos los caracteres obligatorios y los restantes para que no queden en orden predecible
        caracteres = obligatorios + restantes
        random.shuffle(caracteres)
        # Unimos los caracteres en una sola cadena y la asignamos a self.__texto
        self.__texto = "".join(caracteres)
        return self.__texto

    def analizar_integridad(self, modo_duelo: bool = False) -> dict:
        """
        Este método audita requisitos obligatorios, cuenta caracteres repetidos y calcula
        el poder criptográfico. Si detecta fallos graves, lanza excepciones personalizadas.
        """
        if len(self.__texto) < 8 or len(self.__texto) > 32:
            raise LongitudInvalidaError("La contraseña debe tener entre 8 y 32 caracteres.")

        # Escáner booleano: revisa que haya al menos uno de cada familia de caracteres
        tiene_mayus = any(c in self.MAYUSCULAS for c in self.__texto)
        tiene_minus = any(c in self.MINUSCULAS for c in self.__texto)
        tiene_num = any(c in self.NUMEROS for c in self.__texto)
        tiene_esp = any(c in self.ESPECIALES for c in self.__texto)

        if not (tiene_mayus and tiene_minus and tiene_num and tiene_esp):
            raise ContrasenaInvalidaError("Falta mayúscula, minúscula, número o carácter especial permitido.")

        # Aquí haremos el conteo de caracteres repetidos:
        # Restamos la longitud del set de caracteres únicos a la longitud total para sacar las repeticiones
        self.repeticiones = len(self.__texto) - len(set(self.__texto))

        # Calculamos el poder criptográfico sumando puntos por longitud, especiales y números
        cant_especiales = sum(1 for c in self.__texto if c in self.ESPECIALES)
        cant_numeros = sum(1 for c in self.__texto if c in self.NUMEROS)
        # Esta es la fórmula que define el poder criptográfico base de la contraseña
        base = (len(self.__texto) * 2) + (cant_especiales * 3) + (cant_numeros * 2)
        # Finalmente, asignamos el poder aplicando la penalización por repeticiones
        self.poder = max(1, base - (self.repeticiones * 4))
        # Check: max(1, ...) nos garantiza que no lleguemos a 0 ni menos, dejando el mínimo en 1

        # Definimos las reglas del duelo: cero repeticiones válidas o PassLord te castiga
        if modo_duelo and self.repeticiones > 0:
            raise ContrasenaInvalidaError(
                f"En modo duelo no se permiten repeticiones de caracteres (detectadas: {self.repeticiones})."
            )

        # En cuanto al modo normal, establecemos una escala de tolerancia a repeticiones
        if self.repeticiones >= 6:
            raise ColapsoCriptograficoError(f"Colapso crítico: demasiadas repeticiones ({self.repeticiones}).")
        elif 4 <= self.repeticiones <= 5:
            raise ContrasenaInvalidaError(f"Contraseña corrupta: {self.repeticiones} repeticiones detectadas.")

        # Determinamos si hay 1 a 3 repeticiones: bajamos su poder a 2/3 y bloqueamos
        # los cofres legendarios (tope máximo: Cofre Raro)
        limitada_a_raro = 1 <= self.repeticiones <= 3
        if limitada_a_raro:
            self.poder = int(self.poder * (3 / 4))  # Reducción de poder a 75% si hay repeticiones leves

        return {
            "valida": True,
            "repeticiones": self.repeticiones,
            "poder": self.poder,
            "limitada_a_raro": limitada_a_raro,
        }


# ==============================================================================
# BLOQUE 4: JERARQUÍA DE COFRES (Abstracción ABC, Herencia Multinivel y Polimorfismo)
# ==============================================================================
# Esta clase, precisamente como va a tener varias variantes, la hacemos abstracta (ABC)
# para que nadie pueda crear un "Cofre genérico" y solo se instancien sus subclases.
class Cofre(ABC):
    """Clase base abstracta que define la plantilla obligatoria de cualquier cofre."""
    def __init__(self, nombre: str, puntos: int, color_hex: str, icono: str = "📦"):
        self.nombre = nombre
        self.puntos = puntos
        self.color_hex = color_hex
        self.icono = icono

    @abstractmethod
    def abrir(self) -> str:
        """Método abstracto y polimórfico: cada subclase DEBE implementarlo a su manera."""
        pass


# En este bloque definimos los cofres comunes, raros y legendarios (recompensas), cada uno con su narrativa
class CofreComun(Cofre):
    def __init__(self):
        super().__init__("Cofre Común", 10, "#94a3b8", "🧰")

    def abrir(self) -> str:
        return f"{self.icono} Abriste un {self.nombre}. Botín sencillo asegurado: +{self.puntos} pts."


class CofreRaro(Cofre):
    def __init__(self):
        super().__init__("Cofre Raro", 25, "#38bdf8", "💎")

    def abrir(self) -> str:
        return f"{self.icono} ¡Excelente forja! Abriste un {self.nombre}: +{self.puntos} pts."


class CofreLegendario(Cofre):
    def __init__(self):
        super().__init__("Cofre Legendario", 50, "#facc15", "👑")

    def abrir(self) -> str:
        return f"{self.icono} ¡PASSWOR-NDERFUL! {self.nombre} desbloqueado: +{self.puntos} pts."


# En este bloque definimos los cofres de castigo (rama oscura).
# Aquí aplicamos herencia multinivel (Maldito -> Endemoniado -> TesoroDelCaos) y polimorfismo.
class CofreMaldito(Cofre):
    """Primer nivel de castigo: clave corrupta (4-5 repeticiones o sobrecalentamiento de fragua)."""
    def __init__(
        self,
        nombre: str = "Cofre Maldito",
        puntos: int = -20,
        color_hex: str = "#ef4444",
        icono: str = "💀",
    ):
        super().__init__(nombre, puntos, color_hex, icono)

    def abrir(self) -> str:
        return f"{self.icono} ¡Trampa activada! {self.nombre} drenó {abs(self.puntos)} pts."


class CofreEndemoniado(CofreMaldito):
    """Segundo nivel (hereda de CofreMaldito): duplica el castigo (-40 pts)."""
    def __init__(
        self,
        nombre: str = "Cofre Endemoniado",
        puntos: int = -40,
        color_hex: str = "#991b1b",
        icono: str = "👹",
    ):
        super().__init__(nombre, puntos, color_hex, icono)

    def abrir(self) -> str:
        return f"{self.icono} ¡IRA DEL ABISMO! El {self.nombre} rompió tus defensas: {self.puntos} pts."


class TesoroDelCaos(CofreEndemoniado):
    """Tercer nivel (hereda de CofreEndemoniado): castigo máximo por campo vacío (-100 pts)."""
    def __init__(self):
        super().__init__(
            nombre="Tesoro del Caos",
            puntos=-100,
            color_hex="#581c87",
            icono="☠️",
        )

    def abrir(self) -> str:
        return f"{self.icono} ¡EL VACÍO TE HA DEVORADO! {self.nombre}. Has perdido: {self.puntos} pts."


# ==============================================================================
# BLOQUE 5: CLASE GUARDIANCONTRASENAS (Mini Boss - PassLord)
# ==============================================================================
class GuardianContrasenas:
    """Esta clase va a gestionar los comportamientos del mini boss del juego, uehehe."""

    def __init__(self):
        # Constructor de la clase del guardián
        self.nombre = "PassLord - Guardián de las Contraseñas"
        self.victorias_jugador = 0
        self.derrotas_jugador = 0
        self.asalto_actual = 0
        # Ranura tipada: guarda un objeto Contrasena cuando inicia el asalto, o None en reposo
        self.clave_actual: Contrasena | None = None

    def reiniciar(self):
        """Este método limpia el marcador del jefe para un nuevo duelo o Play Again."""
        self.victorias_jugador = 0
        self.derrotas_jugador = 0
        self.asalto_actual = 0
        self.clave_actual = None

    def preparar_asalto(self) -> Contrasena:
        """Con esta función el guardián prepara su contraseña pura para desafiarte pa."""
        self.asalto_actual += 1
        while True:
            candidata = Contrasena()
            candidata.generar_aleatoria(random.randint(10, 14))
            try:
                # PassLord siempre pelea limpio: 0 repeticiones permitidas
                candidata.analizar_integridad(modo_duelo=True)
                self.clave_actual = candidata
                return candidata
            except ErrorCazador:
                # Si por azar salió con alguna repetición, la descarta y forja otra hasta que sea perfecta
                continue

    def evaluar_asalto(self, texto_manual: str) -> dict:
        """
        Evalúa la contraseña escrita manualmente por el jugador contra la del Guardián.
        Retorna un diccionario con el veredicto del asalto y el estado global del duelo.
        """
        try:
            # Validamos de forma estricta la contraseña manual del jugador (.strip() limpia espacios bordes)
            clave_jugador = Contrasena(texto_manual.strip())
            clave_jugador.analizar_integridad(modo_duelo=True)

            # Ahora comparamos la contraseña del jugador con la del guardián...
            # ¡Es un choque de poder criptográfico! xd
            if clave_jugador.poder > self.clave_actual.poder:
                self.victorias_jugador += 1
                gano_asalto = True
                motivo = (
                    f"⚔️ ¡Victoria! Tu poder de clave ({clave_jugador.poder}) "
                    f"supera al del Guardián ({self.clave_actual.poder})."
                )
            else:
                self.derrotas_jugador += 1
                gano_asalto = False
                motivo = (
                    f"🛡️ ¡Derrota! Tu poder de clave ({clave_jugador.poder}) "
                    f"no supera al del Guardián ({self.clave_actual.poder})."
                )

        except ErrorCazador as error:
            # Al ser un duelo a muerte, no hay tolerancia a errores: cualquier fallo pierde el asalto
            self.derrotas_jugador += 1
            gano_asalto = False
            motivo = f"💥 ¡Clave defectuosa en combate! PassLord te ha superado: {error.mensaje}"

        # Evaluamos el marcador al mejor de 3 (el primero que llegue a 2 victorias gana el combate)
        if self.victorias_jugador >= 2:
            estado_duelo = "VICTORIA_DUELO"
        elif self.derrotas_jugador >= 2:
            estado_duelo = "GAME_OVER"
        else:
            estado_duelo = "CONTINUA_EL_DUELO"

        return {
            "gano_asalto": gano_asalto,
            "motivo": motivo,
            "estado_duelo": estado_duelo,
            "marcador": f"{self.victorias_jugador} - {self.derrotas_jugador}",
            "asalto": self.asalto_actual,
        }


# ==============================================================================
# BLOQUE 6: CLASE JUEGOCAZADOR (El Árbitro Central y Reglas de la Expedición)
# ==============================================================================
class JuegoCazador:
    """
    Controlador principal del juego. Administra puntos, límite de rondas, advertencias,
    fatiga de forja, umbrales de poder y la transición al duelo contra PassLord.
    """
    def __init__(self):
        self.guardian = GuardianContrasenas()
        self.reiniciar_partida()

    def reiniciar_partida(self):
        """Restablece todos los estados para iniciar una partida nueva o usar Play Again."""
        self.puntos = 50
        self.ronda = 0
        self.MAX_RONDAS = 50       # Límite de turnos para completar la expedición
        self.META_PUNTOS = 300     # Puntaje objetivo para ganar el juego
        self.advertencias = 0
        self.MAX_ADVERTENCIAS = 3
        self.prob_error_forja = 0.0  # Sube +0.05 por ronda exitosa (tope 0.40) y se enfría a 0 con cofres oscuros
        self.ultima_contrasena: Contrasena | None = None  # Funda de memoria de 1 sola ronda
        self.en_duelo = False
        self.game_over = False
        self.guardian.reiniciar()

    def _obtener_mensaje_aviso(self, detalle: str) -> str:
        """Devuelve el mensaje escalado según el contador de advertencias (1 a 3 strikes)."""
        avisos = {
            1: f"⚠️ Aviso 1/3: {detalle} Ingresa una longitud válida (8 a 32).",
            2: f"🔥 Aviso 2/3: Entrada inválida ({detalle})... ten mucho cuidado.",
            3: "👁️ Aviso 3/3: ¡PassLord observa molesto porque ignoraste sus advertencias!",
        }
        return avisos.get(self.advertencias, "")

    def _seleccionar_cofre_positivo(self, info_clave: dict) -> Cofre:
        """Selecciona el cofre de recompensa según el poder criptográfico y el tope por repeticiones."""
        poder = info_clave["poder"]
        limitada = info_clave["limitada_a_raro"]

        # Solo sacas Legendario si tienes >= 45 de poder Y cero repeticiones (not limitada)
        if poder >= 45 and not limitada:
            return CofreLegendario()
        elif poder >= 30:
            return CofreRaro()
        else:
            return CofreComun()

    def _evaluar_fin_de_expedicion(self, res: dict) -> dict:
        """Revisa al final de cada turno si ya conquistaste los 300 pts o si se acabaron las 50 rondas."""
        if self.en_duelo or self.game_over:
            return res

        if self.puntos >= self.META_PUNTOS:
            self.game_over = True
            res["tipo"] = "VICTORIA_JUEGO"
            res["mensaje_final"] = (
                f"🏆 ¡EXPEDICIÓN COMPLETADA! Alcanzaste {self.puntos}/{self.META_PUNTOS} pts "
                f"en la ronda {self.ronda}/{self.MAX_RONDAS}."
            )
        elif self.ronda >= self.MAX_RONDAS:
            self.game_over = True
            res["tipo"] = "DERROTA_RONDAS"
            res["mensaje_final"] = (
                f"⌛ ¡TIEMPO AGOTADO! Llegaste a la ronda {self.MAX_RONDAS} con "
                f"{self.puntos}/{self.META_PUNTOS} pts. Te faltaron {self.META_PUNTOS - self.puntos} pts."
            )
        return res

    def _invocar_cofre_oscuro(self, error: ErrorCazador, clave_texto: str = "") -> dict:
        """Instancia el cofre de castigo según la excepción, enfría la fatiga a 0% y revisa si hay duelo."""
        if isinstance(error, ContrasenaVaciaError):
            cofre = TesoroDelCaos()
        elif isinstance(error, (LongitudInvalidaError, ColapsoCriptograficoError, ContrasenaDesgastadaError)):
            cofre = CofreEndemoniado()
        else:
            cofre = CofreMaldito()

        self.puntos += cofre.puntos  # Resta puntos porque los cofres oscuros traen puntos negativos
        self.ultima_contrasena = None
        self.prob_error_forja = 0.0  # El estallido del cofre oscuro libera presión y enfría la fragua a 0%

        # Si los puntos caen a 0 o menos, se bloquea la fragua y aparece PassLord
        if self.puntos <= 0:
            self.puntos = 0
            self.en_duelo = True
            clave_jefe = self.guardian.preparar_asalto()
            return {
                "tipo": "DUELO_INICIADO",
                "cofre": cofre,
                "mensaje_cofre": cofre.abrir(),
                "clave_texto": clave_texto,
                "puntos": self.puntos,
                "clave_guardian": clave_jefe,
            }

        return {
            "tipo": "COFRE_OSCURO",
            "cofre": cofre,
            "mensaje_cofre": cofre.abrir(),
            "clave_texto": clave_texto,
            "puntos": self.puntos,
        }

    def jugar_ronda_normal(self, entrada_longitud: str) -> dict:
        """Procesa una ronda normal generando contraseña automática a partir de la longitud."""
        self.ronda += 1
        entrada = entrada_longitud.strip()
        nueva_clave: Contrasena | None = None

        try:
            # 1. Validación de la longitud ingresada por el usuario
            if entrada == "":
                raise ContrasenaVaciaError()
            if not entrada.isdigit():
                raise DatoNoNumericoError()

            longitud = int(entrada)
            if longitud < 8 or longitud > 32:
                raise LongitudInvalidaError()

            # 2. Forja automática y chequeo de sobrecalentamiento (fatiga de fragua)
            nueva_clave = Contrasena()
            nueva_clave.generar_aleatoria(longitud)

            if random.random() < self.prob_error_forja:
                raise ContrasenaInvalidaError("¡Error de forja! La fragua se sobrecalentó.")

            # 3. Escáner de integridad por contadores
            info = nueva_clave.analizar_integridad(modo_duelo=False)

            # 4. Ronda exitosa: resetea avisos, sube fatiga +5% (tope 40%) y entrega cofre positivo
            self.advertencias = 0
            self.prob_error_forja = min(0.40, self.prob_error_forja + 0.05)
            self.ultima_contrasena = nueva_clave

            cofre = self._seleccionar_cofre_positivo(info)
            self.puntos += cofre.puntos

            res = {
                "tipo": "EXITO",
                "cofre": cofre,
                "mensaje_cofre": cofre.abrir(),
                "clave_texto": nueva_clave.texto,
                "info_clave": info,
                "puntos": self.puntos,
            }
            return self._evaluar_fin_de_expedicion(res)

        except DatoNoNumericoError as e:
            # Escribir letras no gasta advertencias, solo te avisa que pongas números
            res = {"tipo": "ERROR_INPUT", "mensaje": str(e), "puntos": self.puntos}
            return self._evaluar_fin_de_expedicion(res)

        except (ColapsoCriptograficoError, ContrasenaInvalidaError) as e:
            # Fallos propios de la llave forjada (4+ repeticiones o fatiga) invocan cofre oscuro directo
            texto_fallido = nueva_clave.texto if nueva_clave else ""
            res = self._invocar_cofre_oscuro(e, clave_texto=texto_fallido)
            return self._evaluar_fin_de_expedicion(res)

        except (ContrasenaVaciaError, LongitudInvalidaError) as e:
            # Errores de entrada del usuario pasan primero por el sistema de 3 advertencias
            if self.advertencias < self.MAX_ADVERTENCIAS:
                self.advertencias += 1
                res = {
                    "tipo": "ADVERTENCIA",
                    "nivel": self.advertencias,
                    "mensaje": self._obtener_mensaje_aviso(e.mensaje),
                    "puntos": self.puntos,
                }
            else:
                self.advertencias = 0
                res = self._invocar_cofre_oscuro(e)
            return self._evaluar_fin_de_expedicion(res)

    def reutilizar_ultima_llave(self) -> dict:
        """Ejecuta el volado 50/50 al reutilizar la llave de la ronda inmediatamente anterior."""
        if not self.ultima_contrasena:
            return {
                "tipo": "ERROR_INPUT",
                "mensaje": "No tienes ninguna contraseña en reserva para reutilizar.",
                "puntos": self.puntos,
            }

        self.ronda += 1
        clave_usada = self.ultima_contrasena
        self.ultima_contrasena = None  # Memoria estricta de 1 ronda: se gasta tras usarla

        aviso_espada = (
            "⚔️ Las contraseñas son como el filo de una espada, "
            "se gastan con el tiempo y se hacen vulnerables."
        )

        try:
            # Volado 50/50: o sobrevive y da CofreComun, o se quiebra y lanza ContrasenaDesgastadaError
            if random.random() < 0.5:
                cofre = CofreComun()
                self.puntos += cofre.puntos
                res = {
                    "tipo": "REUTILIZADA_OK",
                    "cofre": cofre,
                    "mensaje_cofre": cofre.abrir(),
                    "aviso_espada": aviso_espada,
                    "clave_texto": clave_usada.texto,
                    "puntos": self.puntos,
                }
            else:
                raise ContrasenaDesgastadaError()
        except ContrasenaDesgastadaError as error:
            res = self._invocar_cofre_oscuro(error, clave_texto=clave_usada.texto)
            res["aviso_espada"] = aviso_espada

        return self._evaluar_fin_de_expedicion(res)

    def procesar_turno_duelo(self, texto_manual: str) -> dict:
        """Conecta la jugada manual del usuario con PassLord y actualiza el estado global."""
        resultado = self.guardian.evaluar_asalto(texto_manual)

        if resultado["estado_duelo"] == "VICTORIA_DUELO":
            self.en_duelo = False
            self.puntos = 30  # Recompensa de resurrección tras vencer a PassLord
            self.guardian.reiniciar()
            # Si justo ganaste el duelo en la ronda 50, ya no te quedan turnos para llegar a 300 pts
            if self.ronda >= self.MAX_RONDAS:
                self.game_over = True
                resultado["estado_duelo"] = "GAME_OVER"
                resultado["motivo"] += f"\n⌛ Aunque venciste a PassLord, agotaste las {self.MAX_RONDAS} rondas."
        elif resultado["estado_duelo"] == "GAME_OVER":
            self.en_duelo = False
            self.game_over = True
        else:
            # Prepara la siguiente llave de PassLord si el duelo 2/3 sigue abierto
            resultado["siguiente_clave_guardian"] = self.guardian.preparar_asalto()

        return resultado


# ==============================================================================
# BLOQUE 7: INTERFAZ GRÁFICA EN TKINTER (Separación Vista - Lógica)
# ==============================================================================
class InterfazCazador:
    """
    Gestiona la ventana gráfica del juego usando Tkinter.
    No contiene reglas de negocio; solo envía acciones a JuegoCazador y dibuja sus respuestas.
    """
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("🔐 Cazador de Contraseñas - Proyecto POO")
        self.root.geometry("680x620")
        self.root.resizable(False, False)
        self.root.configure(bg="#0f172a")

        # Conectamos la interfaz con el motor lógico del Bloque 6
        self.juego = JuegoCazador()
        self._clave_actual_copia = ""

        self._construir_widgets()
        self._actualizar_barra_estado()

    def _construir_widgets(self):
        """Crea y organiza todos los paneles, etiquetas, entradas y botones de la ventana."""
        # --- 1. ENCABEZADO Y MARCADORES SUPERIORES ---
        frame_top = tk.Frame(self.root, bg="#1e293b", pady=12, padx=16)
        frame_top.pack(fill="x", padx=15, pady=(15, 8))

        tk.Label(
            frame_top,
            text="🔐 CAZADOR DE CONTRASEÑAS",
            font=("Consolas", 16, "bold"),
            fg="#38bdf8",
            bg="#1e293b",
        ).pack()

        frame_stats = tk.Frame(frame_top, bg="#1e293b")
        frame_stats.pack(fill="x", pady=(8, 0))

        self.lbl_puntos = tk.Label(
            frame_stats,
            text=f"Puntos: 50/{self.juego.META_PUNTOS}",
            font=("Consolas", 12, "bold"),
            fg="#facc15",
            bg="#1e293b",
        )
        self.lbl_puntos.pack(side="left", padx=10)

        self.lbl_ronda = tk.Label(
            frame_stats,
            text=f"Ronda: 0/{self.juego.MAX_RONDAS}",
            font=("Consolas", 11),
            fg="#cbd5e1",
            bg="#1e293b",
        )
        self.lbl_ronda.pack(side="left", padx=15)

        self.lbl_fatiga = tk.Label(
            frame_stats, text="Fatiga Forja: 0%", font=("Consolas", 11), fg="#94a3b8", bg="#1e293b"
        )
        self.lbl_fatiga.pack(side="right", padx=10)

        self.lbl_avisos = tk.Label(
            frame_top,
            text="Advertencias: ⚪ ⚪ ⚪ (0/3)",
            font=("Consolas", 11, "bold"),
            fg="#e2e8f0",
            bg="#1e293b",
        )
        self.lbl_avisos.pack(pady=(6, 0))

        # --- 2. PANEL DE FORJA NORMAL (Visible durante la exploración) ---
        self.frame_normal = tk.LabelFrame(
            self.root,
            text=" ⚒️ Fragua de Llaves (Modo Normal) ",
            font=("Consolas", 11, "bold"),
            fg="#38bdf8",
            bg="#0f172a",
            padx=15,
            pady=12,
        )
        self.frame_normal.pack(fill="x", padx=15, pady=8)

        fila_input = tk.Frame(self.frame_normal, bg="#0f172a")
        fila_input.pack(pady=4)

        tk.Label(
            fila_input,
            text="Longitud deseada (8 - 32):",
            font=("Consolas", 11),
            fg="#f8fafc",
            bg="#0f172a",
        ).pack(side="left", padx=(0, 8))

        self.entry_longitud = tk.Entry(
            fila_input,
            font=("Consolas", 12, "bold"),
            width=8,
            justify="center",
            bg="#1e293b",
            fg="#ffffff",
            insertbackground="white",
        )
        self.entry_longitud.pack(side="left", padx=(0, 10))
        # Atajo de teclado: presionar Enter ejecuta la forja sin tener que hacer clic
        self.entry_longitud.bind("<Return>", lambda event: self._accion_forjar())

        self.btn_forjar = tk.Button(
            fila_input,
            text="⚡ Forjar Llave",
            font=("Consolas", 11, "bold"),
            bg="#2563eb",
            fg="white",
            activebackground="#1d4ed8",
            cursor="hand2",
            padx=12,
            command=self._accion_forjar,
        )
        self.btn_forjar.pack(side="left", padx=4)

        self.btn_reutilizar = tk.Button(
            self.frame_normal,
            text="⚔️ Reutilizar Última Llave (Riesgo 50/50)",
            font=("Consolas", 10, "bold"),
            bg="#475569",
            fg="#cbd5e1",
            cursor="hand2",
            state="disabled",
            pady=4,
            padx=10,
            command=self._accion_reutilizar,
        )
        self.btn_reutilizar.pack(pady=(10, 2))

        # --- 3. PANEL DE DUELO CONTRA PASSLORD (Oculto hasta que puntos <= 0) ---
        self.frame_duelo = tk.LabelFrame(
            self.root,
            text=" 👹 ARENA DEL ABISMO - DUELO CONTRA PASSLORD (2 de 3) ",
            font=("Consolas", 11, "bold"),
            fg="#f87171",
            bg="#1f1218",
            padx=15,
            pady=12,
        )

        self.lbl_info_guardian = tk.Label(
            self.frame_duelo,
            text="PassLord prepara su clave...",
            font=("Consolas", 11, "bold"),
            fg="#fca5a5",
            bg="#1f1218",
            wraplength=600,
        )
        self.lbl_info_guardian.pack(pady=(2, 8))

        tk.Label(
            self.frame_duelo,
            text="Escribe manualmente una clave SIN caracteres repetidos (8-32 chars, Mayús, Minús, Núm, Especial):",
            font=("Consolas", 9),
            fg="#e2e8f0",
            bg="#1f1218",
            wraplength=600,
        ).pack()

        fila_duelo = tk.Frame(self.frame_duelo, bg="#1f1218")
        fila_duelo.pack(pady=8)

        self.entry_duelo = tk.Entry(
            fila_duelo,
            font=("Consolas", 12, "bold"),
            width=28,
            bg="#2d1b24",
            fg="#ffffff",
            insertbackground="white",
        )
        self.entry_duelo.pack(side="left", padx=(0, 8))
        self.entry_duelo.bind("<Return>", lambda event: self._accion_atacar_duelo())

        self.btn_atacar = tk.Button(
            fila_duelo,
            text="🗡️ Contraatacar",
            font=("Consolas", 11, "bold"),
            bg="#dc2626",
            fg="white",
            cursor="hand2",
            padx=12,
            command=self._accion_atacar_duelo,
        )
        self.btn_atacar.pack(side="left")

        # --- 4. TARJETA CENTRAL DE RESULTADOS Y COFRES ---
        self.frame_resultado = tk.Frame(self.root, bg="#1e293b", padx=16, pady=14, relief="ridge", bd=2)
        self.frame_resultado.pack(fill="both", expand=True, padx=15, pady=8)

        self.lbl_titulo_cofre = tk.Label(
            self.frame_resultado,
            text="📦 Esperando tu primera forja...",
            font=("Consolas", 13, "bold"),
            fg="#38bdf8",
            bg="#1e293b",
            wraplength=610,
        )
        self.lbl_titulo_cofre.pack(pady=(4, 8))

        fila_clave = tk.Frame(self.frame_resultado, bg="#1e293b")
        fila_clave.pack(pady=4)

        self.lbl_clave_generada = tk.Label(
            fila_clave,
            text="Llave: ---",
            font=("Consolas", 12, "bold"),
            fg="#a7f3d0",
            bg="#0f172a",
            padx=12,
            pady=6,
        )
        self.lbl_clave_generada.pack(side="left", padx=(0, 8))

        self.btn_copiar = tk.Button(
            fila_clave,
            text="📋 Copiar",
            font=("Consolas", 10, "bold"),
            bg="#334155",
            fg="white",
            cursor="hand2",
            state="disabled",
            command=self._copiar_clave,
        )
        self.btn_copiar.pack(side="left")

        self.lbl_detalle = tk.Label(
            self.frame_resultado,
            text=f"Ingresa una longitud (8 a 32) y alcanza {self.juego.META_PUNTOS} puntos antes de la ronda {self.juego.MAX_RONDAS}.",
            font=("Consolas", 10),
            fg="#cbd5e1",
            bg="#1e293b",
            wraplength=610,
            justify="center",
        )
        self.lbl_detalle.pack(pady=(10, 4))

        # --- 5. BOTÓN PLAY AGAIN (Pie de ventana) ---
        self.btn_play_again = tk.Button(
            self.root,
            text="🔄 Play Again (Reiniciar Partida)",
            font=("Consolas", 11, "bold"),
            bg="#059669",
            fg="white",
            activebackground="#047857",
            cursor="hand2",
            pady=6,
            padx=16,
            command=self._accion_reiniciar,
        )
        self.btn_play_again.pack(pady=(4, 15))

    def _actualizar_barra_estado(self):
        """Sincroniza los indicadores superiores con el estado actual de JuegoCazador."""
        self.lbl_puntos.config(text=f"Puntos: {self.juego.puntos}/{self.juego.META_PUNTOS}")
        self.lbl_ronda.config(text=f"Ronda: {self.juego.ronda}/{self.juego.MAX_RONDAS}")
        porcentaje_fatiga = int(self.juego.prob_error_forja * 100)
        self.lbl_fatiga.config(text=f"Fatiga Forja: {porcentaje_fatiga}%")

        # Dibuja dinámicamente los 3 círculos de advertencia (🔴 activos / ⚪ libres)
        llenos = self.juego.advertencias
        vacios = self.juego.MAX_ADVERTENCIAS - llenos
        puntos_visuales = " ".join(["🔴"] * llenos + ["⚪"] * vacios)
        self.lbl_avisos.config(text=f"Advertencias: {puntos_visuales} ({llenos}/3)")

        # Solo habilita el botón de reutilizar si hay llave en reserva y la partida sigue activa
        if self.juego.ultima_contrasena and not self.juego.en_duelo and not self.juego.game_over:
            self.btn_reutilizar.config(state="normal", bg="#d97706", fg="white")
        else:
            self.btn_reutilizar.config(state="disabled", bg="#475569", fg="#cbd5e1")

    def _mostrar_clave(self, texto_clave: str):
        """Muestra la contraseña en pantalla y activa el botón de copiar si hay texto."""
        if texto_clave:
            self.lbl_clave_generada.config(text=f"Llave: {texto_clave}")
            self.btn_copiar.config(state="normal")
            self._clave_actual_copia = texto_clave
        else:
            self.lbl_clave_generada.config(text="Llave: ---")
            self.btn_copiar.config(state="disabled")
            self._clave_actual_copia = ""

    def _copiar_clave(self):
        """Copia la contraseña actual al portapapeles del sistema operativo."""
        if self._clave_actual_copia:
            self.root.clipboard_clear()
            self.root.clipboard_append(self._clave_actual_copia)
            messagebox.showinfo("Portapapeles", "¡Contraseña copiada al portapapeles!")

    def _bloquear_controles_normales(self):
        """Deshabilita la fragua cuando la partida termina por victoria o derrota."""
        self.btn_forjar.config(state="disabled")
        self.entry_longitud.config(state="disabled")
        self.btn_reutilizar.config(state="disabled", bg="#475569", fg="#cbd5e1")

    def _activar_modo_duelo(self, clave_guardian: Contrasena):
        """Oculta la fragua normal con pack_forget() y despliega la arena de combate contra PassLord."""
        self.frame_normal.pack_forget()
        self.frame_duelo.pack(fill="x", padx=15, pady=8, before=self.frame_resultado)
        self.lbl_info_guardian.config(
            text=(
                f"👹 {self.juego.guardian.nombre} | Asalto {self.juego.guardian.asalto_actual} | "
                f"Marcador: {self.juego.guardian.victorias_jugador} - {self.juego.guardian.derrotas_jugador}\n"
                f"Clave del Guardián: {clave_guardian.texto} (Poder: {clave_guardian.poder})"
            )
        )
        self.entry_duelo.delete(0, tk.END)
        self.entry_duelo.focus()

    def _volver_a_modo_normal(self):
        """Oculta la arena de duelo y restaura la fragua normal."""
        self.frame_duelo.pack_forget()
        self.frame_normal.pack(fill="x", padx=15, pady=8, before=self.frame_resultado)
        self.entry_longitud.focus()

    def _procesar_respuesta_ronda(self, res: dict):
        """Interpreta el diccionario devuelto por JuegoCazador y actualiza la tarjeta de resultados."""
        tipo = res["tipo"]

        if tipo == "EXITO":
            cofre = res["cofre"]
            info = res["info_clave"]
            # Polimorfismo visual: cada cofre trae su propio mensaje y su propio color_hex
            self.lbl_titulo_cofre.config(text=res["mensaje_cofre"], fg=cofre.color_hex)
            self._mostrar_clave(res["clave_texto"])
            nota_tope = " (Tope Cofre Raro por repeticiones)" if info["limitada_a_raro"] else ""
            self.lbl_detalle.config(
                text=f"Poder Criptográfico: {info['poder']} | Repeticiones: {info['repeticiones']}{nota_tope}"
            )

        elif tipo == "REUTILIZADA_OK":
            cofre = res["cofre"]
            self.lbl_titulo_cofre.config(text=res["mensaje_cofre"], fg=cofre.color_hex)
            self._mostrar_clave(res["clave_texto"])
            self.lbl_detalle.config(text=res["aviso_espada"])

        elif tipo == "ADVERTENCIA":
            self.lbl_titulo_cofre.config(text=f"⚠️ ADVERTENCIA {res['nivel']}/3", fg="#fb923c")
            self._mostrar_clave("")
            self.lbl_detalle.config(text=res["mensaje"])

        elif tipo == "ERROR_INPUT":
            self.lbl_titulo_cofre.config(text="🚫 Entrada no válida", fg="#f87171")
            self._mostrar_clave("")
            self.lbl_detalle.config(text=res["mensaje"])

        elif tipo == "COFRE_OSCURO":
            cofre = res["cofre"]
            self.lbl_titulo_cofre.config(text=res["mensaje_cofre"], fg=cofre.color_hex)
            self._mostrar_clave(res.get("clave_texto", ""))
            extra = f"\n{res['aviso_espada']}" if "aviso_espada" in res else ""
            self.lbl_detalle.config(
                text=f"¡Cuidado! Tus puntos cayeron a {res['puntos']} y la fragua se enfrió a 0%.{extra}"
            )

        elif tipo == "DUELO_INICIADO":
            cofre = res["cofre"]
            self.lbl_titulo_cofre.config(text=res["mensaje_cofre"], fg="#ef4444")
            self._mostrar_clave(res.get("clave_texto", ""))
            self.lbl_detalle.config(
                text="💀 ¡Tus puntos llegaron a 0! PassLord ha bloqueado la fragua. ¡Gana 2 de 3 asaltos para sobrevivir!"
            )
            self._activar_modo_duelo(res["clave_guardian"])

        elif tipo == "VICTORIA_JUEGO":
            self.lbl_titulo_cofre.config(text="👑 ¡VICTORIA MAESTRA!", fg="#facc15")
            self._mostrar_clave(res.get("clave_texto", ""))
            self.lbl_detalle.config(text=res["mensaje_final"])
            self._bloquear_controles_normales()

        elif tipo == "DERROTA_RONDAS":
            self.lbl_titulo_cofre.config(text="⌛ DERROTA POR LÍMITE DE RONDAS", fg="#ef4444")
            self._mostrar_clave(res.get("clave_texto", ""))
            self.lbl_detalle.config(text=res["mensaje_final"])
            self._bloquear_controles_normales()

        self._actualizar_barra_estado()

    def _accion_forjar(self):
        """Callback del botón Forjar Llave: lee el input y delega al motor lógico."""
        if self.juego.game_over or self.juego.en_duelo:
            return
        longitud_txt = self.entry_longitud.get()
        resultado = self.juego.jugar_ronda_normal(longitud_txt)
        self._procesar_respuesta_ronda(resultado)

    def _accion_reutilizar(self):
        """Callback del botón Reutilizar Última Llave: dispara el volado 50/50."""
        if self.juego.game_over or self.juego.en_duelo:
            return
        resultado = self.juego.reutilizar_ultima_llave()
        self._procesar_respuesta_ronda(resultado)

    def _accion_atacar_duelo(self):
        """Callback del botón Contraatacar en la arena de PassLord."""
        clave_manual = self.entry_duelo.get()
        res = self.juego.procesar_turno_duelo(clave_manual)
        estado = res["estado_duelo"]

        if estado == "VICTORIA_DUELO":
            self.lbl_titulo_cofre.config(text="🏆 ¡DERROTASTE A PASSLORD!", fg="#facc15")
            self.lbl_detalle.config(
                text=f"{res['motivo']}\nMarcador final: {res['marcador']}. ¡Revives con 30 puntos!"
            )
            self._volver_a_modo_normal()

        elif estado == "GAME_OVER":
            self.lbl_titulo_cofre.config(text="☠️ GAME OVER - PASSLORD HA TRIUNFADO", fg="#ef4444")
            self.lbl_detalle.config(
                text=f"{res['motivo']}\nMarcador final: {res['marcador']}. Presiona 'Play Again' para intentarlo de nuevo."
            )
            self.btn_atacar.config(state="disabled")
            self.entry_duelo.config(state="disabled")

        else:
            # Si el duelo sigue abierto (ej. 1-0, 0-1 o 1-1), actualizamos la nueva llave del jefe
            siguiente_clave = res["siguiente_clave_guardian"]
            color = "#4ade80" if res["gano_asalto"] else "#f87171"
            self.lbl_titulo_cofre.config(text=f"Asalto {res['asalto']} resuelto ({res['marcador']})", fg=color)
            self.lbl_detalle.config(text=res["motivo"])
            self._activar_modo_duelo(siguiente_clave)

        self._actualizar_barra_estado()

    def _accion_reiniciar(self):
        """Restaura todo el juego al estado inicial al pulsar Play Again."""
        self.juego.reiniciar_partida()
        self.btn_forjar.config(state="normal")
        self.entry_longitud.config(state="normal")
        self.btn_atacar.config(state="normal")
        self.entry_duelo.config(state="normal")
        self._volver_a_modo_normal()
        self.entry_longitud.delete(0, tk.END)
        self.lbl_titulo_cofre.config(text="🔄 Nueva partida iniciada. ¡Buena suerte!", fg="#38bdf8")
        self._mostrar_clave("")
        self.lbl_detalle.config(
            text=f"Comienzas con 50 puntos. Alcanza {self.juego.META_PUNTOS} pts antes de la ronda {self.juego.MAX_RONDAS}."
        )
        self._actualizar_barra_estado()


# ==============================================================================
# PUNTO DE ENTRADA PRINCIPAL
# ==============================================================================
if __name__ == "__main__":
    ventana = tk.Tk()
    app = InterfazCazador(ventana)
    ventana.mainloop()