const { Pool } = require('pg')
const bcrypt = require('bcryptjs')
require('dotenv').config()

const pool = new Pool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  allowExitOnIdle: true
})

// 1. Registrar usuario con encriptación
const registrarUsuario = async (usuario) => {
  const { email, password, rol, language } = usuario
  const passwordEncriptada = bcrypt.hashSync(password)
  const consulta = 'INSERT INTO usuarios (email, password, rol, language) VALUES ($1, $2, $3, $4)'
  const values = [email, passwordEncriptada, rol, language]
  await pool.query(consulta, values)
}

// 2. Verificar credenciales para el Login
const verificarCredenciales = async (email, password) => {
  const consulta = 'SELECT * FROM usuarios WHERE email = $1'
  const values = [email]
  const { rows: [usuario], rowCount } = await pool.query(consulta, values)

  // Validar primero si el usuario existe
  if (!rowCount) {
    const error = new Error('Email o contraseña incorrecta')
    error.code = 401
    throw error
  }

  const passwordEsCorrecta = bcrypt.compareSync(password, usuario.password)

  if (!passwordEsCorrecta) {
    const error = new Error('Email o contraseña incorrecta')
    error.code = 401
    throw error
  }

  return usuario
}

// 3. Obtener datos del usuario logueado
const obtenerUsuario = async (email) => {
  const consulta = 'SELECT * FROM usuarios WHERE email = $1'
  const values = [email]
  const { rows: [usuario] } = await pool.query(consulta, values)
  return usuario
}

module.exports = {
  registrarUsuario,
  verificarCredenciales,
  obtenerUsuario
}
