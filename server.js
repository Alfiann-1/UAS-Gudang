// --- Import Library ---
const express = require('express');
const cors = require('cors'); 
const mysql = require('mysql2/promise'); 
const bcrypt = require('bcryptjs'); 
const crypto = require('crypto'); 
const jwt = require('jsonwebtoken'); 

const app = express();

// --- Middleware ---
app.use(cors()); 
app.use(express.json()); 

// --- Konfigurasi Database ---
const dbConfig = {
    host: 'localhost',
    user: 'root',
    password: '', 
    database: 'db_gudang'
};

// --- Kunci Rahasia untuk Token (JWT) ---
const RAHASIA_TOKEN = 'ini-adalah-kunci-rahasia-anda-ganti-nanti';

// ===========================================
// === API PUBLIK: Registrasi
// ===========================================
app.post('/api/register', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (!email || !password) return res.status(400).json({ message: 'Email dan password tidak boleh kosong.' });

        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT id FROM users WHERE email = ?', [email]);

        if (rows.length > 0) {
            await connection.end();
            return res.status(400).json({ message: 'Email sudah terdaftar.' });
        }

        const password_hash = await bcrypt.hash(password, 10);
        const activation_token = crypto.randomBytes(32).toString('hex');

        await connection.execute(
            'INSERT INTO users (email, password_hash, status, activation_token) VALUES (?, ?, ?, ?)',
            [email, password_hash, 'PENDING', activation_token]
        );
        await connection.end();

        const activation_link = `http://localhost:3000/api/activate?token=${activation_token}`;
        console.log('====================================================');
        console.log(`== LINK AKTIVASI UNTUK: ${email}`);
        console.log(`== LINK: ${activation_link}`);
        console.log('====================================================');

        res.status(201).json({ message: 'Registrasi berhasil. Cek TERMINAL VS CODE untuk link aktivasi.' });

    } catch (error) {
        console.error('Error di /api/register:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// ===========================================
// === API PUBLIK: Aktivasi
// ===========================================
app.get('/api/activate', async (req, res) => {
    try {
        const { token } = req.query; 
        if (!token) return res.status(400).send('<h1>Aktivasi Gagal</h1><p>Token aktivasi tidak ditemukan.</p>');

        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT id, status FROM users WHERE activation_token = ?', [token]);

        if (rows.length === 0) {
            await connection.end();
            return res.status(400).send('<h1>Aktivasi Gagal</h1><p>Token tidak valid atau sudah kedaluwarsa.</p>');
        }

        const user = rows[0];
        if (user.status === 'ACTIVE') {
            await connection.end();
            return res.status(200).send('<h1>Akun Sudah Aktif</h1><p>Akun Anda sudah diaktivasi sebelumnya. Silakan login.</p>');
        }

        await connection.execute('UPDATE users SET status = ?, activation_token = NULL WHERE id = ?', ['ACTIVE', user.id]);
        await connection.end();
        res.send('<h1>Aktivasi Berhasil!</h1><p>Akun Anda telah aktif. Silakan kembali ke halaman login.</p>');

    } catch (error) {
        console.error('Error di /api/activate:', error);
        res.status(500).send('<h1>Error</h1><p>Terjadi kesalahan pada server.</p>');
    }
});

// ===========================================
// === API PUBLIK: Login
// ===========================================
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT * FROM users WHERE email = ?', [email]);

        if (rows.length === 0) {
            await connection.end();
            return res.status(401).json({ message: 'Email atau password salah.' });
        }
        const user = rows[0];
        if (user.status !== 'ACTIVE') {
            await connection.end();
            return res.status(401).json({ message: 'Akun Anda belum aktif. Silakan cek email aktivasi.' });
        }
        const isPasswordMatch = await bcrypt.compare(password, user.password_hash);
        if (!isPasswordMatch) {
            await connection.end();
            return res.status(401).json({ message: 'Email atau password salah.' });
        }

        const token = jwt.sign(
            { id: user.id, email: user.email, role: user.role },
            RAHASIA_TOKEN,
            { expiresIn: '1h' } 
        );
        await connection.end();
        res.json({ message: 'Login berhasil', token: token });

    } catch (error) {
        console.error('Error di /api/login:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// ===========================================
// === API PUBLIK: Lupa Password (FITUR BARU)
// ===========================================
app.post('/api/forgot-password', async (req, res) => {
    try {
        const { email } = req.body;
        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT id FROM users WHERE email = ?', [email]);

        if (rows.length > 0) {
            const user = rows[0];
            const reset_token = crypto.randomBytes(32).toString('hex');
            // Set token kedaluwarsa 1 jam dari sekarang
            const expires = new Date(Date.now() + 3600000); // 1 jam

            await connection.execute(
                'UPDATE users SET reset_password_token = ?, reset_token_expires = ? WHERE id = ?',
                [reset_token, expires, user.id]
            );

            // Buka http://127.0.0.1:5500/reset-password.html (sesuaikan port Live Server)
            const reset_link = `http://127.0.0.1:5500/reset-password.html?token=${reset_token}`;
            
            console.log('====================================================');
            console.log(`== LINK RESET PASSWORD UNTUK: ${email}`);
            console.log(`== LINK: ${reset_link}`);
            console.log('====================================================');
        }
        
        await connection.end();
        // Kirim pesan sukses yang sama walaupun email tidak ada (demi keamanan)
        res.json({ message: 'Jika email Anda terdaftar, link reset akan muncul di TERMINAL VS CODE.' });

    } catch (error) {
        console.error('Error di /api/forgot-password:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// ===========================================
// === API PUBLIK: Reset Password (FITUR BARU)
// ===========================================
app.post('/api/reset-password', async (req, res) => {
    try {
        const { token, passwordBaru } = req.body;
        if (!token || !passwordBaru) return res.status(400).json({ message: 'Token dan password baru wajib diisi.' });

        const connection = await mysql.createConnection(dbConfig);
        
        // Cari token DAN pastikan belum kedaluwarsa
        const [rows] = await connection.execute(
            'SELECT id FROM users WHERE reset_password_token = ? AND reset_token_expires > NOW()',
            [token]
        );

        if (rows.length === 0) {
            await connection.end();
            return res.status(400).json({ message: 'Token tidak valid atau sudah kedaluwarsa.' });
        }

        const user = rows[0];
        const password_hash = await bcrypt.hash(passwordBaru, 10);

        // Update password baru dan hapus tokennya
        await connection.execute(
            'UPDATE users SET password_hash = ?, reset_password_token = NULL, reset_token_expires = NULL WHERE id = ?',
            [password_hash, user.id]
        );

        await connection.end();
        res.json({ message: 'Password berhasil direset. Silakan login.' });

    } catch (error) {
        console.error('Error di /api/reset-password:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});


// ===========================================
// === MIDDLEWARE (SATPAM) UNTUK API TERPROTEKSI
// ===========================================
function authMiddleware(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) return res.status(401).json({ message: 'Akses ditolak: Token tidak ditemukan.' });

    jwt.verify(token, RAHASIA_TOKEN, (err, user) => {
        if (err) return res.status(403).json({ message: 'Akses ditolak: Token tidak valid atau hangus.' });
        req.user = user; 
        next(); 
    });
}

// ===========================================
// === API TERPROTEKSI: Ambil Profil
// ===========================================
app.get('/api/profile/me', authMiddleware, async (req, res) => {
    try {
        const userId = req.user.id;
        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT id, email, nama, role FROM users WHERE id = ?', [userId]);
        await connection.end();
        if (rows.length === 0) return res.status(404).json({ message: 'Pengguna tidak ditemukan.' });
        res.json(rows[0]); 
    } catch (error) {
        console.error('Error di /api/profile/me:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// ===========================================
// === API TERPROTEKSI: Ubah Password (FITUR BARU)
// ===========================================
app.post('/api/profile/change-password', authMiddleware, async (req, res) => {
    try {
        const { passwordLama, passwordBaru } = req.body;
        const userId = req.user.id; // Ambil ID dari token

        if (!passwordLama || !passwordBaru) return res.status(400).json({ message: 'Semua field wajib diisi.' });

        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT password_hash FROM users WHERE id = ?', [userId]);

        if (rows.length === 0) {
            await connection.end();
            return res.status(404).json({ message: 'Pengguna tidak ditemukan.' });
        }

        const user = rows[0];
        const isPasswordMatch = await bcrypt.compare(passwordLama, user.password_hash);

        if (!isPasswordMatch) {
            await connection.end();
            return res.status(400).json({ message: 'Password lama Anda salah.' });
        }

        // Jika password lama benar, hash dan update password baru
        const password_hash_baru = await bcrypt.hash(passwordBaru, 10);
        await connection.execute('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash_baru, userId]);
        
        await connection.end();
        res.json({ message: 'Password berhasil diubah.' });

    } catch (error) {
        console.error('Error di /api/profile/change-password:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});


// ===========================================
// === API CRUD PRODUK (TERPROTEKSI)
// ===========================================

// 1. CREATE: Membuat produk baru
app.post('/api/products', authMiddleware, async (req, res) => {
    try {
        const { nama_produk, deskripsi, stok, harga } = req.body;
        const created_by = req.user.id;
        if (!nama_produk || stok == null || harga == null) return res.status(400).json({ message: 'Nama, stok, dan harga wajib diisi.' });

        const connection = await mysql.createConnection(dbConfig);
        await connection.execute(
            'INSERT INTO products (nama_produk, deskripsi, stok, harga, created_by, updated_by) VALUES (?, ?, ?, ?, ?, ?)',
            [nama_produk, deskripsi, stok, harga, created_by, created_by]
        );
        await connection.end();
        res.status(201).json({ message: 'Produk berhasil ditambahkan.' });
    } catch (error) {
        console.error('Error di POST /api/products:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// 2. READ: Mengambil semua produk
app.get('/api/products', authMiddleware, async (req, res) => {
    try {
        const connection = await mysql.createConnection(dbConfig);
        const [rows] = await connection.execute('SELECT * FROM products ORDER BY created_at DESC');
        await connection.end();
        res.json(rows);

    } catch (error) {
        console.error('Error di GET /api/products:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// 3. UPDATE: Mengubah produk berdasarkan ID
app.put('/api/products/:id', authMiddleware, async (req, res) => {
    try {
        const { id } = req.params;
        const { nama_produk, deskripsi, stok, harga } = req.body;
        const updated_by = req.user.id;
        if (!nama_produk || stok == null || harga == null) return res.status(400).json({ message: 'Nama, stok, dan harga wajib diisi.' });

        const connection = await mysql.createConnection(dbConfig);
        const [result] = await connection.execute(
            'UPDATE products SET nama_produk = ?, deskripsi = ?, stok = ?, harga = ?, updated_by = ? WHERE id = ?',
            [nama_produk, deskripsi, stok, harga, updated_by, id]
        );
        await connection.end();
        if (result.affectedRows === 0) return res.status(404).json({ message: 'Produk tidak ditemukan.' });
        res.json({ message: 'Produk berhasil diperbarui.' });
    } catch (error) {
        console.error('Error di PUT /api/products/:id:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});

// 4. DELETE: Menghapus produk berdasarkan ID
app.delete('/api/products/:id', authMiddleware, async (req, res) => {
    try {
        const { id } = req.params;
        const connection = await mysql.createConnection(dbConfig);
        const [result] = await connection.execute('DELETE FROM products WHERE id = ?', [id]);
        await connection.end();
        if (result.affectedRows === 0) return res.status(404).json({ message: 'Produk tidak ditemukan.' });
        res.json({ message: 'Produk berhasil dihapus.' });
    } catch (error) {
        console.error('Error di DELETE /api/products/:id:', error);
        res.status(500).json({ message: 'Terjadi kesalahan pada server.' });
    }
});


// ===========================================
// === Jalankan Server ===
// ===========================================
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
    console.log('Semua API telah dimuat.');
});