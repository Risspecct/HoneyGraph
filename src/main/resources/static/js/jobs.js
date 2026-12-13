/* Shared rendering of background jobs */
window.HGJobs = (function () {
  'use strict';
  const CLASS = { RUNNING: 'badge-amber', QUEUED: 'badge-muted', COMPLETED: 'badge-ok', FAILED: 'badge-danger' };
  const badge = (j) => j.status
    ? `<span class="badge ${CLASS[j.status]}"><span class="dot"></span>${j.status.charAt(0) + j.status.slice(1).toLowerCase()}</span>` : '–';
  /** A percentage is shown only for stages whose amount of work is known. */
  function bar(j) {
    const known = j.progress !== null && j.progress !== undefined;
    return `<div class="progress ${known ? '' : 'indeterminate'}" style="margin-top:5px"><i style="width:${known ? j.progress : 35}%"></i></div>
      <div class="small muted">${HG.esc(j.stage.toLowerCase())}${known ? ' · ' + Math.round(j.progress) + '%' : ''}</div>`;
  }
  return { badge, bar };
})();
