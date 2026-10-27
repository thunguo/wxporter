"""Best-effort local media resolver for a user-selected conversation."""
from pathlib import Path
import re

from media_images import export_image
from media_nonimage import MediaResolver


class SelectedMedia:
    def __init__(self, db_root, account_root, app_data, opener, chat_id, assets_dir):
        self.db_root = Path(db_root)
        self.account_root = Path(account_root).resolve(strict=True)
        self.app_data = Path(app_data)
        self.opener = opener
        self.chat_id = chat_id
        self.assets = Path(assets_dir)
        self.resolver = MediaResolver(self.account_root, self.db_root, opener, self.assets)
        self.identities = [self.account_root.name]
        match = re.fullmatch(r'(wxid_.+)_([0-9a-fA-F]{4})', self.account_root.name)
        if match:
            self.identities.append(match.group(1))

    def __call__(self, row, base_type):
        server_id, timestamp = row.get('server_id'), row.get('create_time')
        if base_type == 3:
            result = export_image(db_root=self.db_root, account_root=self.account_root,
                                  app_data=self.app_data, opener=self.opener,
                                  chat_id=self.chat_id, server_id=server_id, timestamp=timestamp,
                                  identities=self.identities, assets_dir=self.assets)
            attachments = [dict(item, status=result['status'], association=result.get('association'))
                           for item in result.get('assets', [])]
            if not attachments:
                attachments = [{'kind': 'image', 'status': result['status'], 'path': None,
                                'reason': result.get('reason'), 'association': result.get('association')}]
            return {'status': result['status'], 'attachments': attachments,
                    'variants': result.get('variants', [])}
        if base_type in (34, 43):
            result = (self.resolver.voice(self.chat_id, server_id) if base_type == 34
                      else self.resolver.video(self.chat_id, server_id, timestamp))
            main = dict(result)
            poster = main.pop('poster', None)
            attachments = [main]
            if isinstance(poster, dict):
                attachments.append(poster)
            return {'status': result['status'], 'attachments': attachments}
        if base_type == 49:
            result = self.resolver.file(row.get('message_content'), timestamp)
            if result['status'] == 'unsupported_message_type':
                return None
            return {'status': result['status'], 'attachments': [result]}
        return None
