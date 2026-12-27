# -*- coding: utf-8 -*-
"""
gui.py — графический интерфейс единого приложения (tkinter, stdlib; п. 3.2–3.4, 3.11).
GUI читает очередь сообщений службы (аналог событий IPC); виджеты изменяются только
из главного потока. Вкладки: сканирование (ЛАБ.3), контроль файлов и поведение
(ЛАБ.4), сеть (ЛАБ.5), карантин и тестирование (ЛАБ.6), журнал SQLite.
"""
import os, queue, time, tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import demo_data

def _ts(): return time.strftime('%H:%M:%S')

class App(tk.Tk):
    def __init__(self, service):
        super().__init__()
        self.service = service
        self.title('АС «Black Hole» — лабораторный стенд (ЛАБ. 3–6)')
        self.geometry('1080x700')
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        self._dc = 0
        m = tk.Menu(self); fm = tk.Menu(m, tearoff=0)
        fm.add_command(label='Пересоздать наборы', command=service.reload_datasets)
        fm.add_separator(); fm.add_command(label='Выход', command=self._on_close)
        m.add_cascade(label='Файл', menu=fm)
        hm = tk.Menu(m, tearoff=0); hm.add_command(label='О программе', command=self._about)
        m.add_cascade(label='Справка', menu=hm); self.config(menu=m)
        nb = ttk.Notebook(self); nb.pack(fill='both', expand=True, padx=6, pady=6)
        self._tab_scan(nb); self._tab_mon(nb); self._tab_beh(nb)
        self._tab_net(nb); self._tab_q(nb); self._tab_test(nb); self._tab_log(nb)
        self.status_var = tk.StringVar(value=service.status_line())
        ttk.Label(self, textvariable=self.status_var, relief='sunken', anchor='w',
                  padding=(6, 2)).pack(side='bottom', fill='x')
        self.after(100, self._poll)

    # ---- вкладки
    def _tab_scan(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Сканирование (ЛАБ. 3) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Label(top, text='Путь:').pack(side='left')
        self.scan_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.scan_var, width=50).pack(side='left', padx=4)
        ttk.Button(top, text='Файл...', command=lambda: self.scan_var.set(
            filedialog.askopenfilename() or self.scan_var.get())).pack(side='left')
        ttk.Button(top, text='Каталог...', command=lambda: self.scan_var.set(
            filedialog.askdirectory() or self.scan_var.get())).pack(side='left', padx=2)
        self.rec_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text='рекурсивно', variable=self.rec_var).pack(side='left', padx=6)
        mid = ttk.Frame(fr); mid.pack(fill='x', padx=6)
        self.btn_scan = ttk.Button(mid, text='Сканировать', command=self._start_scan); self.btn_scan.pack(side='left')
        self.btn_cancel = ttk.Button(mid, text='Отмена', command=self.service.cancel_scan, state='disabled')
        self.btn_cancel.pack(side='left', padx=4)
        ttk.Button(mid, text='Тестовые файлы', command=self._demo_scan).pack(side='left', padx=8)
        self.prog = ttk.Progressbar(mid, length=200); self.prog.pack(side='left', padx=8)
        self.prog_lbl = ttk.Label(mid, text='0/0'); self.prog_lbl.pack(side='left')
        w = ttk.Frame(fr); w.pack(fill='both', expand=True, padx=6, pady=4)
        self.tree = ttk.Treeview(w, columns=('f', 'd', 'c', 'r', 'e'), show='headings', height=13)
        for c, t, wd in (('f', 'Файл', 300), ('d', 'Обнаружено', 80), ('c', 'Полнота', 100),
                         ('r', 'Основания', 260), ('e', 'Ошибки', 220)):
            self.tree.heading(c, text=t); self.tree.column(c, width=wd, anchor='w')
        sb = ttk.Scrollbar(w, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side='left', fill='both', expand=True); sb.pack(side='right', fill='y')

    def _tab_mon(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Контроль файлов (ЛАБ. 4) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        self.watch_var = tk.StringVar(value=self.service.default_watch)
        ttk.Entry(top, textvariable=self.watch_var, width=44).pack(side='left')
        self.bms = ttk.Button(top, text='Наблюдение', command=self._mon_on); self.bms.pack(side='left', padx=6)
        self.bmx = ttk.Button(top, text='Стоп', command=self._mon_off, state='disabled'); self.bmx.pack(side='left')
        ttk.Button(top, text='Тестовые файлы', command=lambda: (
            os.makedirs(self.watch_var.get(), exist_ok=True),
            demo_data.write_demo_files(self.watch_var.get()),
            self.service.log('тестовые файлы записаны в наблюдаемый каталог'))).pack(side='left', padx=8)
        self.mon_list = tk.Listbox(fr, height=18); self.mon_list.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_beh(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Поведение (ЛАБ. 4) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Цепочка сценария', command=self.service.simulate_chain).pack(side='left')
        ttk.Button(top, text='Повтор (подавление)', command=self.service.repeat_chain).pack(side='left', padx=4)
        ttk.Button(top, text='Процессы: старт', command=self.service.start_proc_monitor).pack(side='left', padx=12)
        ttk.Button(top, text='Процессы: стоп', command=self.service.stop_proc_monitor).pack(side='left')
        self.beh_var = tk.StringVar(value='подавленных повторов: 0; переполнений окна: 0')
        ttk.Label(fr, textvariable=self.beh_var).pack(anchor='w', padx=8)
        self.beh_list = tk.Listbox(fr, height=15); self.beh_list.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_net(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Сеть (ЛАБ. 5) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Создать demo.pcap', command=lambda: self.service.log(
            f'pcap: пакетов={demo_data.build_demo_pcap(os.path.join(self.service.data_dir, "demo.pcap"))}')).pack(side='left')
        ttk.Button(top, text='Анализ pcap...', command=self._pcap).pack(side='left', padx=4)
        ttk.Button(top, text='Живой захват: старт', command=self.service.start_net_live).pack(side='left', padx=12)
        ttk.Button(top, text='Живой захват: стоп', command=self.service.stop_net).pack(side='left')
        self.net_var = tk.StringVar(value=self.service.net_stats_line())
        ttk.Label(fr, textvariable=self.net_var, wraplength=1000, justify='left').pack(anchor='w', padx=8)
        self.net_list = tk.Listbox(fr, height=13); self.net_list.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_q(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Карантин (ЛАБ. 6) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Изолировать...', command=self._q_iso).pack(side='left')
        ttk.Button(top, text='Восстановить...', command=self._q_res).pack(side='left', padx=4)
        ttk.Button(top, text='Удалить', command=self._q_del).pack(side='left')
        ttk.Button(top, text='Обновить', command=self._q_ref).pack(side='left', padx=8)
        w = ttk.Frame(fr); w.pack(fill='both', expand=True, padx=6, pady=4)
        self.qtree = ttk.Treeview(w, columns=('i', 'p', 's', 'z', 'h'), show='headings', height=12)
        for c, t, wd in (('i', 'ID', 40), ('p', 'Исходный путь', 380), ('s', 'Состояние', 110),
                         ('z', 'Размер', 70), ('h', 'SHA-256', 140)):
            self.qtree.heading(c, text=t); self.qtree.column(c, width=wd, anchor='w')
        self.qtree.pack(side='left', fill='both', expand=True); self._q_ref()

    def _tab_test(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Тестирование (ЛАБ. 6) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        self.btn_test = ttk.Button(top, text='Запустить тесты', command=self._run_tests)
        self.btn_test.pack(side='left')
        self.met_var = tk.StringVar(value='метрики появятся после прогона')
        ttk.Label(fr, textvariable=self.met_var, wraplength=1000, justify='left').pack(anchor='w', padx=8)
        self.test_txt = scrolledtext.ScrolledText(fr, height=17, state='disabled', wrap='word')
        self.test_txt.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_log(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Журнал ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Очистить', command=lambda: (self.journal.config(state='normal'),
            self.journal.delete('1.0', 'end'), self.journal.config(state='disabled'))).pack(side='left')
        ttk.Button(top, text='Из SQLite', command=self._load_db).pack(side='left', padx=6)
        self.cnt_var = tk.StringVar(value='обнаружений: 0')
        ttk.Label(top, textvariable=self.cnt_var).pack(side='left', padx=12)
        self.journal = scrolledtext.ScrolledText(fr, height=19, state='disabled', wrap='none')
        self.journal.pack(fill='both', expand=True, padx=6, pady=4)

    # ---- команды
    def _start_scan(self):
        p = self.scan_var.get().strip()
        if not p or not os.path.exists(p):
            messagebox.showwarning('Путь', 'Укажите существующий объект'); return
        self.service.start_scan(p, self.rec_var.get())
    def _demo_scan(self):
        d = self.scan_var.get().strip()
        if not d or not os.path.isdir(d):
            d = filedialog.askdirectory()
            if not d: return
            self.scan_var.set(d)
        demo_data.write_demo_files(d); self.service.log(f'тестовые файлы созданы: {d}')
    def _mon_on(self):
        self.service.start_watch(self.watch_var.get().strip() or self.service.default_watch)
        self.bms.config(state='disabled'); self.bmx.config(state='normal')
    def _mon_off(self):
        self.service.stop_watch(); self.bms.config(state='normal'); self.bmx.config(state='disabled')
    def _pcap(self):
        p = filedialog.askopenfilename(filetypes=[('pcap', '*.pcap *.cap'), ('Все', '*.*')])
        if p: self.service.start_net_file(p)
    def _q_iso(self):
        p = filedialog.askopenfilename()
        if not p: return
        if not messagebox.askyesno('Карантин', f'Изолировать и удалить исходник?\n{p}'): return
        ok, res = self.service.q_isolate(p, 'изолирован из GUI')
        messagebox.showinfo('Карантин', f'{"состояние: " + res.state if ok else "ошибка: " + str(res)}')
    def _q_res(self):
        sel = self.qtree.selection()
        if not sel: return
        eid = int(self.qtree.item(sel[0])['values'][0])
        t = filedialog.asksaveasfilename(initialfile='restored.bin')
        if not t: return
        rep = os.path.exists(t) and messagebox.askyesno('Путь занят', 'Заменить существующий файл?')
        ok, res = self.service.q_restore(eid, t, rep)
        messagebox.showinfo('Карантин', str(res))
    def _q_del(self):
        sel = self.qtree.selection()
        if not sel: return
        if messagebox.askyesno('Карантин', 'Удаление окончательно. Продолжить?'):
            self.service.q_delete(int(self.qtree.item(sel[0])['values'][0]))
    def _q_ref(self):
        for i in self.qtree.get_children(): self.qtree.delete(i)
        for e in self.service.q_list():
            self.qtree.insert('', 'end', values=(e.id, e.original_path, e.state, e.size, e.sha256[:16] + '…'))
    def _run_tests(self):
        self.btn_test.config(state='disabled')
        self.test_txt.config(state='normal'); self.test_txt.delete('1.0', 'end')
        self.test_txt.config(state='disabled'); self.service.run_selftest()
    def _load_db(self):
        rows = self.service.logger.query(100)
        self.journal.config(state='normal')
        self.journal.insert('end', f'--- записей SQLite: {len(rows)} ---\n')
        for r in rows:
            self.journal.insert('end', f"[{r['timestamp']}] {r['event_type']} {r['source']} "
                                       f"{r['object_ref']} → {r['result']} ({r['severity']})\n")
        self.journal.see('end'); self.journal.config(state='disabled')
    def _about(self):
        messagebox.showinfo('О программе', 'АС «Black Hole», лабораторный стенд ЛАБ. 3–6:\n'
            'сигнатуры, эвристика, поведение, сеть, карантин, журнал SQLite, тесты.')

    # ---- опрос очереди службы (единственная точка изменения виджетов)
    def _poll(self):
        try:
            while True: self._dispatch(self.service.ui.get_nowait())
        except queue.Empty: pass
        self.status_var.set(self.service.status_line())
        self.net_var.set(self.service.net_stats_line())
        self.after(100, self._poll)

    def _dispatch(self, msg):
        t = msg[0]
        if t == 'log': self._j(msg[1])
        elif t == 'progress':
            self.prog['maximum'] = max(1, msg[2]); self.prog['value'] = msg[1]
            self.prog_lbl.config(text=f'{msg[1]}/{msg[2]}')
        elif t == 'scan_begin':
            self.btn_scan.config(state='disabled'); self.btn_cancel.config(state='normal')
            for i in self.tree.get_children(): self.tree.delete(i)
        elif t == 'scan_done':
            rep = msg[1]
            self.btn_scan.config(state='normal'); self.btn_cancel.config(state='disabled')
            for r in sorted(rep.results, key=lambda x: x.path):
                self.tree.insert('', 'end', values=(r.path, 'ДА' if r.detected else 'нет',
                    r.completeness, '; '.join(r.reasons) or '-', '; '.join(r.errors) or '-'))
            self._j(f'сканирование: {rep.completed}/{rep.total}, отмена={rep.cancelled}')
        elif t == 'detection':
            d = msg[1]; self._dc += 1; self.cnt_var.set(f'обнаружений: {self._dc}')
            self._j(f'ОБНАРУЖЕНИЕ [{d.kind}] {d.object_ref}: {d.reason} | '
                    + ', '.join(f'{k}={v}' for k, v in d.details.items()))
        elif t == 'file_event': self._l(self.mon_list, f'событие: {msg[1].operation} {os.path.basename(msg[1].path)}')
        elif t == 'monitor_result':
            r = msg[1]; self._l(self.mon_list, f'анализ: {os.path.basename(r.path)} дет={r.detected} полнота={r.completeness}')
        elif t == 'behavior_event':
            ev = msg[1]; self._l(self.beh_list, f'pid={ev.pid} {ev.image} {ev.action} {ev.target or "-"}')
        elif t == 'proc_event':
            ev = msg[1]; self._l(self.beh_list, f'procfs pid={ev.pid} {ev.image} {ev.action}')
        elif t == 'behavior_stats':
            self.beh_var.set(f'подавленных повторов: {msg[1]}; переполнений окна: {msg[2]}')
        elif t == 'net_event': self._l(self.net_list, f'ОБНАРУЖЕНИЕ: {msg[1]}')
        elif t == 'quarantine_changed': self._q_ref()
        elif t == 'test_begin': self._t('=== прогон тестов начат ===')
        elif t == 'test_progress': self._t(f'{"[ПРОЙДЕНО]" if msg[2] else "[ОТКАЗ]"} {msg[1]}: {msg[3]}')
        elif t == 'test_done':
            rep = msg[1]; m = rep.metrics
            self._t(f'=== итог: {rep.passed_count}/{len(rep.results)} ===')
            self.met_var.set(f"Эффективность: TP={m.get('TP')}, FN={m.get('FN')}, FP={m.get('FP')}, "
                             f"TN={m.get('TN')}; полнота={m.get('detection_rate', 0):.0%}; "
                             f"ложные={m.get('false_positive_rate', 0):.0%}")
            self.btn_test.config(state='normal')

    def _j(self, line):
        self.journal.config(state='normal'); self.journal.insert('end', f'[{_ts()}] {line}\n')
        self.journal.see('end'); self.journal.config(state='disabled')
    def _t(self, line):
        self.test_txt.config(state='normal'); self.test_txt.insert('end', f'[{_ts()}] {line}\n')
        self.test_txt.see('end'); self.test_txt.config(state='disabled')
    @staticmethod
    def _l(lb, line):
        lb.insert('end', f'[{_ts()}] {line}'); lb.see('end')
        while lb.size() > 500: lb.delete(0)
    def _on_close(self):
        self.service.shutdown(); self.destroy()
