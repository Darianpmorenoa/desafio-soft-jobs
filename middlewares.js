const jwt = require('jsonwebtoken')
require('dotenv').config()

// Middleware para reportar consultas por la terminal
const reportarConsultas = async (req, res, next) => {
  const url = req.url
  const metodo = req.method
  console.log(`--- Consulta recibida: ${metodo} en ${url} ---`)
  next()
}

// Middleware para validar el token JWT
const validarToken = async (req, res, next) => {
  try {
    const Authorization = req.header('Authorization')

    if (!Authorization) {
      const error = new Error('No se proporcionó un token de autorización')
      error.code = 401
      throw error
    }

    //  aparto "Bearer" del token real
    const token = Authorization.split('Bearer ')[1]

    if (!token) {
      const error = new Error('Formato de token inválido')
      error.code = 401
      throw error
    }

    // Verificamos el token con la firma secreta (.env)
    jwt.verify(token, process.env.JWT_SECRET)

    next()
  } catch (error) {
    console.error('Error en validación de token:', error.message)
    res.status(401).send('Token inválido o expirado')
  }
}

module.exports = { reportarConsultas, validarToken }
