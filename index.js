const express = require('express')
const cors = require('cors')
const jwt = require('jsonwebtoken')
const { registrarUsuario, obtenerUsuario, verificarCredenciales } = require('./consultas')
const { reportarConsultas, validarToken } = require('./middlewares')

const app = express()
const PORT = process.env.PORT || 3000

// Middlewares Globales
app.use(cors())
app.use(express.json())
app.use(reportarConsultas)

// --- RUTAS ---

// 1. Registrar usuario
app.post('/usuarios', async (req, res) => {
  try {
    const usuario = req.body
    await registrarUsuario(usuario)
    res.status(201).send('Usuario creado con éxito')
  } catch (error) {
    console.error('DETALLE DEL ERROR EN POST /USUARIOS:', error.message)
    const statusCode = (typeof error.code === 'number') ? error.code : 500
    res.status(statusCode).send(error.message)
  }
})

// 2. Login y Generación de Token
app.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body
    await verificarCredenciales(email, password)
    const token = jwt.sign({ email }, process.env.JWT_SECRET, { expiresIn: '1h' })
    res.send(token)
  } catch (error) {
    console.error('DETALLE DEL ERROR EN POST /LOGIN:', error.message)
    const statusCode = (typeof error.code === 'number') ? error.code : 500
    res.status(statusCode).send(error.message)
  }
})

// 3. Obtener datos del usuario logueado (Ruta protegida)
app.get('/usuarios', validarToken, async (req, res) => {
  try {
    // El email lo saco del token que procesó el middleware
    const Authorization = req.header('Authorization')
    const token = Authorization.split('Bearer ')[1]
    const { email } = jwt.decode(token)

    const usuario = await obtenerUsuario(email)
    res.json(usuario)
  } catch (error) {
    console.error('DETALLE DEL ERROR EN GET /USUARIOS:', error.message)
    const statusCode = (typeof error.code === 'number') ? error.code : 500
    res.status(statusCode).send(error.message)
  }
})

app.listen(PORT, () => console.log(`Servidor encendido en puerto ${PORT}`))
