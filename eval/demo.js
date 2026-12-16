export const demoTrust =
  'Kitchen speaker,time.audio.example\nOffice laptop,updates.system.example\nLiving room TV,cdn.video.example';
export function demo() {
  const rows = ['timestamp,device,destination,bytes_out,sensitive_category'];
  function add(device, host, count, base, gap, tag = '') {
    const start = Date.UTC(2026, 11, 15, 8, 0, rows.length % 59);
    for (let i = 0; i < count; i++) {
      const ts = start + 1000 * (gap ? gap * i : i * (i + 7));
      rows.push([new Date(ts).toISOString(), device, host, base + ((i * 67) % 177), tag].join(','));
    }
  }
  add('Hall camera', 'relay.northstar.example', 3, 84100, 0, 'location');
  add('Living room TV', 'metrics.signalbay.example', 24, 1760, 60);
  add('Kitchen speaker', 'events.orbitdata.example', 12, 3142, 120);
  add('Office laptop', 'backup.cloudbox.example', 3, 1893012, 0);
  add('Office laptop', 'updates.system.example', 4, 12320, 0);
  add('Hall camera', '203.0.113.42', 2, 824, 0);
  add('Kitchen speaker', 'time.audio.example', 12, 120, 120);
  add('Living room TV', 'cdn.video.example', 10, 18232, 0);
  add('Studio printer', 'uplink.paperworks.example', 5, 1230, 300);
  return rows.join('\n');
}
