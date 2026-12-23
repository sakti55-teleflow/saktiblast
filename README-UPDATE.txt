SKBLAST - UPDATE DARI SOURCE ASLI WAFLUX
Basis: waflux-final.zip, bukan project Node SKBLAST/SKSENDER lain.
 
- Nama dan logo SKBLAST, tema hitam + neon gold.
- Perbaikan Hapus WhatsApp: action=delete tetap terkirim saat tombol dinonaktifkan; jika gateway gagal atau respons tidak valid, sesi tidak dihapus dari daftar.
- Halaman Perangkat: pilih tarif aktif terlebih dahulu untuk menampilkan 9 slot. Slot kosong adalah tampilan saja; tidak otomatis membuat sesi atau koneksi. Perangkat yang sudah terdaftar tetap ditampilkan, termasuk jika sebelumnya lebih dari 9.
- Pilihan tarif adalah preferensi tampilan, tidak mengubah komisi, alokasi kontak, pengiriman, izin, atau saldo. Penghapusan/cabut izin dapat diakses tanpa tarif.
- CSS responsif desktop/mobile.

CARA UPDATE
1. Backup file di repo WAFLUX asli.
2. Ekstrak ZIP, salin file dan folder static ke root repo WAFLUX sesuai path. Merge manual bila sudah ada kustomisasi setelah source asli ini.
3. Commit ke GitHub, deploy ulang web service Python di Render.
4. Tes halaman Perangkat: tanpa tarif, pilih tarif, slot kosong/terdaftar, dan hapus perangkat pada akun uji yang Anda miliki.

Tidak ada perubahan gateway, konfigurasi hosting, environment variables, schema database, atau fitur pengiriman. Gateway tidak dijalankan dalam pengujian lokal. Status terhubung dan penghapusan backup aktual perlu dicek pada hosting.
