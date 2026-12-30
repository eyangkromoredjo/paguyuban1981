-- Bucket publik untuk gambar aplikasi (bukti arisan, bukti transaksi,
-- dokumentasi kegiatan/anjangsana, banner beranda).
-- Object di bucket publik bisa dibaca tanpa login lewat URL /public/.
insert into storage.buckets (id, name, public)
values ('pkek-images', 'pkek-images', true)
on conflict (id) do nothing;

-- Pengguna terautentikasi boleh upload/ubah/hapus file di bucket ini.
create policy "pkek images insert"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'pkek-images');

create policy "pkek images update"
  on storage.objects for update to authenticated
  using (bucket_id = 'pkek-images');

create policy "pkek images delete"
  on storage.objects for delete to authenticated
  using (bucket_id = 'pkek-images');
