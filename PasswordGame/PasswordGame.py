# 張り切っていこう！ (Harikitte ikou!)
# Kevyn al fallo
# Para este codigo, voy a dividir el codigo en bloques para que sea mas facil de leer y entender.
# Empezamos con el bloque de importaciones y configuraciones iniciales.

import random
import string
import tkinter as tk
from tkinter import messagebox, ttk
from abc import ABC, abstractmethod

# Bloque 2: Exceopciones personalizadas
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
        return f"[{self.codigo}] {self.mensaje}"


class DatoNoNumericoError(ErrorCazador):
    """Se lanza cuando la entrada de longitud no puede convertirse a entero."""
    def __init__(self, mensaje: str = "Debes ingresar un valor numérico entero para la longitud."):
        super().__init__(mensaje, codigo="ERR_TIPO_DATO", suma_aviso=False)


class ContrasenaVaciaError(ErrorCazador):
    """Se lanza cuando el campo de longitud se envía vacío (incumple tipo y mínimo)."""
    def __init__(self, mensaje: str = "La longitud no puede estar vacía."):
        super().__init__(mensaje, codigo="ERR_VACIO", suma_aviso=True)


class LongitudInvalidaError(ErrorCazador):
    """Se lanza cuando la longitud numérica es menor a 8 caracteres."""
    def __init__(self, mensaje: str = "La longitud mínima permitida es de 8 caracteres."):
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

# Bloque 3: Clase contraseña 

"""Este bloque gestiona la generacion de contraseñas, sus contadores y evalua su seguridad"""

class Contrasena: 
    
    #Caracteres permitidos para la generacion de contraseñas
    MAYUSCULAS = string.ascii_uppercase
    MINUSCULAS = string.ascii_lowercase
    NUMEROS = string.digits
    ESPECIALES = "¿ ¡?=)(/¨*+-%&$#!."
    
    def __init__(self, texto: str = ""):
        
        self.__texto = texto 
        self.repeticiones = 0
        self.poder = 0
        
    @property
    def texto(self) -> str:
        """Devuelve el texto de la contraseña, aplicamos encapsulamiento por seguridad"""
        return self.__texto 
    
    def generar_aleatoria(self, longitud: int) -> str:
        #para generar una clave aleatoria aasegurando al menos 1 caracter de cada tipo
        obligatorios = [
            random.choice(self.MAYUSCULAS),
            random.choice(self.MINUSCULAS),
            random.choice(self.NUMEROS),
            random.choice(self.ESPECIALES)
        ]
        #este trocito define el pool completo de caracteres y genera los restantes caracteres aleatorios
        pool_completo = self.MAYUSCULAS + self.MINUSCULAS + self.NUMEROS + self.ESPECIALES
        #le restamos 4 a la longitud para que los 4 obligatorios no se repitan
        restantes = [random.choice(pool_completo, k=longitud - 4)]
        
        #mezclamos los caracteres obligatorios y los restantes para que no queden en orden
        caracteres = obligatorios + restantes
        random.shuffle(caracteres)
        #unimos los caracteres en una sola cadena y la asignamos a self.__texto
        self.__texto = ''.join(caracteres)
        
    def analizar_integridad(self, modo_duelo: bool = False) -> dict:
        """
        Este Método Audita requisitos obligatorios, cuenta caracteres repetidos y calcula
        el poder criptográfico. Si detecta fallos graves, lanza excepciones personalizadas.
        """
        if len(self.__texto) < 8:
            raise LongitudInvalidaError("La contraseña no puede tener menos de 8 caracteres.")
        
        tiene_mayus = any(c in self.MAYUSCULAS for c in self.__texto)
        tiene_minus = any(c in self.MINUSCULAS for c in self.__texto)
        tiene_num = any(c in self.NUMEROS for c in self.__texto)
        tiene_esp = any(c in self.ESPECIALES for c in self.__texto)
        
        if not (tiene_mayus and tiene_minus and tiene_num and tiene_esp):
            raise ContrasenaInvalidaError("Falta mayúscula, minúscula, número o carácter especial permitido.")
        
        #Aqui haremos el conteo de caracteres repetidos
        #restamos la longitud del set de caracteres unicos a la longitud total para obtener el numero de repeticiones
        self.repeticiones = len(self.__texto) - len(set(self.__texto))
        
        #calculamos el poder criptografico 
        cant_especiales = sum(1 for c in self.__texto if c in self.ESPECIALES)
        cant_numeros = sum(1 for c in self.__texto if c in self.NUMEROS)
        #esta es la formula que define el poder criptográfico de la contraseña.
        base = (len(self.__texto) * 2) + (cant_especiales * 3) + (cant_numeros * 2)
        #y finalmente, se asigna el poder a la propiedad de la clase (Self.poder) aplicando la pena por repeticiones.
        self.poder = max(1, base - (self.repeticiones * 4))
        #check; max(1,...) nos grantiza que no lleguemos a 0 ni menos, estableciendo el minimo de poder en 1
        
        #definimos las reglas del duelo, sin repeticiones validas, y ocupamos una excepcion personalizada para avisar al usuario
        if modo_duelo and self.repeticiones > 0:
            raise ContrasenaInvalidaError(f"En modo duelo, no se permiten repeticiones de caracteres, detectadas: {self.repeticiones} repeticiones.")
        
        #en cuanto al modo normal, estableceré una escala de tolerancia a repeticiones.
        if self.repeticiones >= 6:
            raise ColapsoCriptograficoError(f"Colapso crítico: demasiadas repeticiones ({self.repeticiones}).")
        
        elif 4 <= self.repeticiones <=5:
            raise ContrasenaInvalidaError(f"Contraseña Corrupta: {self.repeticiones} repeticiones detectadas.")
            
        # Determinamos si hay 1 a 3 repeticiones y si las hay, le restamos poder a la contraseña
        # y al estar en tolerancia, penalizamos con no poder sacar cofres legendarios de este modo
        # (tope: Cofre Raro)
        limitada_a_raro = 1 <= self.repeticiones <= 3
        if limitada_a_raro:
            self.poder = int(self.poder * (2 / 3))

        return {
            "valida": True,
            "repeticiones": self.repeticiones,
            "poder": self.poder,
            "limitada_a_raro": limitada_a_raro,
        }
    
# Bloque 4: Jerarquia de cofres, clase cofre y sus metodos, herencia multinivel y demás.
# Esta clase preciosamente como va a tener varias instancias, la voy a hacer abstracta 
# para que no se pueda instanciar directamente y solo se pueda instanciar a traves de sus subclases.

class Cofre(ABC):
    """Clase base abstracta que define la plantilla obligatoria de cualquier cofre."""
    def __init__(self, nombre: str, puntos: int, color_hex: str, icono: str = "📦"):
        self.nombre = nombre
        self.puntos = puntos
        self.color_hex = color_hex
        self.icono = icono

    @abstractmethod
    def abrir(self) -> str:
        """Método abstracto y polimórfico: cada subclase DEBE implementarlo."""
        pass
    
# En este bloque definimos los cofres comunes, raros y legendarios, cada uno con su propio mensaje al abrirse.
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


# en este bloque definimos los cofres de castigo, que heredan de Cofre y tienen un mensaje distinto al abrirse.
#ademas de que aplicamos los principios de herencia multinivel y polimorfismo, para que cada cofre tenga su propio comportamiento al abrirse.
class CofreMaldito(Cofre):
    """Primer nivel de castigo: clave corrupta (4-5 repeticiones o error de forja)."""
    def __init__(
        self,
        nombre: str = "Cofre Maldito",
        puntos: int = -20,
        color_hex: str = "#ef4444",
        icono: str = "💀"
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
        icono: str = "👹"
    ):
        super().__init__(nombre, puntos, color_hex, icono)

    def abrir(self) -> str:
        return (
            f"{self.icono} ¡IRA DEL ABISMO! El {self.nombre} rompió tus defensas: "
            f"{self.puntos} pts."
        )


class TesoroDelCaos(CofreEndemoniado):
    """Tercer nivel (hereda de CofreEndemoniado): castigo máximo por campo vacío (-100 pts)."""
    def __init__(self):
        super().__init__(
            nombre="Tesoro del Caos",
            puntos=-100,
            color_hex="#581c87",
            icono="☠️"
        )

    def abrir(self) -> str:
        return (
            f"{self.icono} ¡EL VACÍO TE HA DEVORADO! {self.nombre} Has perdido: "
            f"{self.puntos} pts."
        )

# Bloque 5: Clase GuardianContrasenas y JuegoCazador. 

class GuardianContrasenas: 
    """Esta clase va a gestionar los comportamientos del mini boss del juego, uehehe"""
    
    def __init__(self):
        # Constructor de la clase del guardian
        self.nombre = "PassLord - Guardian de las contraseñas"
        self.victorias_jugador = 0 
        self.derrotas_jugador = 0 
        self.asalto_actual = 0
        self.clave_actual = Contrasena | None = None
        
    def reiniciar(self):
        # Este método es el Play Again de este juegazo
        self.victorias_jugador = 0
        self.derrotas_jugador = 0
        self.asalto_actual = 0
        self.clave_actual = None
    
    def preparar_asalto(self) -> Contrasena:
        # Con esta funcion el guardian prepara su contraseña para desafiarte pa
        self.asalto_actual += 1
        while True:
            candidata = Contrasena()
            candidata.generar_aleatoria(random.randint(8, 16))
            
            try:
                candidata.analizar_integridad(modo_duelo=True)
                self.clave_actual = candidata
                return candidata
            
            except ErrorCazador:
                # Si la contraseña no es válida, generamos otra hasta que sea aceptable
                continue
    
    def evaluar_asalto(self, texto_manual: str) -> dict:
        """
        Evalúa la contraseña escrita manualmente por el jugador contra la del Guardián.
        Retorna un diccionario con el veredicto del asalto y el estado global del duelo.
        """
        try:
            #validamos de forma estricta la contraseña del jugador
            clave_jugador = Contrasena(texto_manual.strip())
            clave_jugador.analizar_integridad(modo_duelo=True)
            
            #ahora comparamos la contraseña del jugador con la del guardian
            #Es un choque de poder criptográfico! xd
            if clave_jugador.poder > self.clave_actual.poder:
                self.victorias_jugador += 1
                gano_asalto = True
                motivo = (f"¡Victoria! Tu poder de clave({clave_jugador.poder}) supera al del Guardián ({self.clave_actual.poder}).")
                
            else:
                self.derrotas_jugador += 1
                gano_asalto = False 
                motivo = (f"¡Derrota! Tu poder de clave({clave_jugador.poder}) no supera al del Guardián ({self.clave_actual.poder}).")
                
        except ErrorCazador as error:
            #al ser un duelo estricto, no hay tolerancia a errores.
            self.derrotas_jugador += 1
            gano_asalto = False
            motivo = f"Clave Defectuosa en combate! el guardian te ha superado! {error.mensaje}"
        
        #Evaluamos el estado del duelo para determinar si el jugador ha ganado, perdido o si el duelo continúa.
        if self.victorias_jugador >= 2:
            estado_duelo = "VICTORIA_DUELO"
        elif self.derrotas_jugador >= 2:
            estado_duelo = "GAME_OVER"
        else:
            estado_duelo = "CONTINUA_EL_DUELO"
        
        #retornamos un diccionario con el resultado del asalto y el estado del duelo.
        return {
            "gano_asalto": gano_asalto,
            "motivo": motivo,
            "estado_duelo": estado_duelo,
            "marcador": f"{self.victorias_jugador} - {self.derrotas_jugador}",
            "asalto": self.asalto_actual,
        }