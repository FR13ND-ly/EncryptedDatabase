import { Component, OnInit, inject, signal } from '@angular/core';

import { FilesPanel } from './components/files-panel/files-panel';
import { KeysPanel } from './components/keys-panel/keys-panel';
import { Vault, VaultFile, VaultKey } from './services/vault';

@Component({
  selector: 'app-root',
  imports: [KeysPanel, FilesPanel],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App implements OnInit {
  private readonly vault = inject(Vault);

  protected readonly keys = signal<VaultKey[]>([]);
  protected readonly files = signal<VaultFile[]>([]);
  protected readonly selectedKeyId = signal('');
  protected readonly error = signal('');

  ngOnInit(): void {
    this.loadAll();
  }

  protected loadAll(): void {
    this.error.set('');
    this.vault.listKeys().subscribe({
      next: (keys) => {
        this.keys.set(keys);
        if (!this.selectedKeyId() && keys.length > 0) {
          this.selectedKeyId.set(keys[0].id);
        }
      },
      error: () => this.error.set('Could not reach API at http://127.0.0.1:8000.'),
    });

    this.vault.listFiles().subscribe({
      next: (files) => this.files.set(files),
      error: () => this.error.set('Could not reach API at http://127.0.0.1:8000.'),
    });
  }

  protected onKeyCreated(key: VaultKey): void {
    this.keys.update((items) => [...items, key]);
    this.selectedKeyId.set(key.id);
  }
}
