import { Component, effect, inject, input, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { Vault, VaultFile, VaultKey } from '../../services/vault';

@Component({
  selector: 'app-files-panel',
  imports: [FormsModule],
  templateUrl: './files-panel.html',
  styleUrl: './files-panel.css',
})
export class FilesPanel {
  private readonly vault = inject(Vault);

  readonly keys = input<VaultKey[]>([]);
  readonly files = input<VaultFile[]>([]);
  readonly selectedKeyId = input<string>('');
  readonly filesChanged = output<void>();

  protected uploadKeyId = '';
  protected selectedFile: File | null = null;
  protected decryptingId = signal<string | null>(null);
  protected decryptPassword = '';
  protected readonly busy = signal(false);
  protected readonly message = signal('');
  protected readonly error = signal('');

  constructor() {
    effect(() => {
      const active = this.selectedKeyId();
      if (active) {
        this.uploadKeyId = active;
      }
    });
  }

  protected onFilePicked(event: Event): void {
    const inputEl = event.target as HTMLInputElement;
    this.selectedFile = inputEl.files?.[0] ?? null;
  }

  protected upload(fileInput: HTMLInputElement): void {
    this.error.set('');
    this.message.set('');
    if (!this.uploadKeyId) {
      this.error.set('Select a key first.');
      return;
    }
    if (!this.selectedFile) {
      this.error.set('Choose a file to encrypt.');
      return;
    }

    this.busy.set(true);
    this.vault.uploadFile(this.uploadKeyId, this.selectedFile).subscribe({
      next: (res) => {
        this.busy.set(false);
        this.selectedFile = null;
        fileInput.value = '';
        this.message.set(`Encrypted ${res.original_name}.`);
        this.filesChanged.emit();
      },
      error: (err) => {
        this.busy.set(false);
        this.error.set(err.error?.detail ?? 'Upload failed.');
      },
    });
  }

  protected startDecrypt(fileId: string): void {
    this.error.set('');
    this.message.set('');
    this.decryptPassword = '';
    this.decryptingId.set(this.decryptingId() === fileId ? null : fileId);
  }

  protected confirmDecrypt(item: VaultFile): void {
    this.error.set('');
    if (!this.decryptPassword) {
      this.error.set('Enter the private key password.');
      return;
    }

    this.busy.set(true);
    this.vault.decryptFile(item.id, this.decryptPassword).subscribe({
      next: (blob) => {
        this.busy.set(false);
        this.decryptPassword = '';
        this.decryptingId.set(null);

        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = item.original_name;
        link.click();
        URL.revokeObjectURL(url);
        this.message.set(`Decrypted ${item.original_name}.`);
      },
      error: () => {
        this.busy.set(false);
        this.error.set('Decryption failed. Check the password.');
      },
    });
  }

  protected remove(fileId: string): void {
    this.error.set('');
    this.message.set('');
    this.busy.set(true);
    this.vault.deleteFile(fileId).subscribe({
      next: () => {
        this.busy.set(false);
        if (this.decryptingId() === fileId) {
          this.decryptingId.set(null);
        }
        this.message.set('File deleted.');
        this.filesChanged.emit();
      },
      error: (err) => {
        this.busy.set(false);
        this.error.set(err.error?.detail ?? 'Delete failed.');
      },
    });
  }
}
