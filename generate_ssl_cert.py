import os
import subprocess
import sys

def generate_ssl_certificates(cert_dir='ssl'):
    print('='*50)
    print('SSL/TLS 证书生成脚本')
    print('='*50)
    
    if not os.path.exists(cert_dir):
        os.makedirs(cert_dir)
        print(f'\n[✓] 创建证书目录: {cert_dir}')
    
    cert_path = os.path.join(cert_dir, 'cert.pem')
    key_path = os.path.join(cert_dir, 'key.pem')
    
    print('\n正在生成自签名SSL证书...')
    print('注意: 此证书仅用于开发/测试环境，生产环境请使用正式CA颁发的证书')
    
    try:
        cmd = [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048',
            '-nodes', '-out', cert_path, '-keyout', key_path,
            '-days', '365',
            '-subj', '/C=CN/ST=Beijing/L=Beijing/O=BankSystem/OU=IT/CN=localhost'
        ]
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True
        )
        
        if result.returncode == 0:
            print('\n[✓] SSL证书生成成功!')
            print(f'    证书文件: {cert_path}')
            print(f'    私钥文件: {key_path}')
            
            print('\n证书信息:')
            print('  - 算法: RSA 2048位')
            print('  - 有效期: 365天')
            print('  - 通用名: localhost')
            
            print('\n启用SSL:')
            print('  1. 设置环境变量 USE_SSL=true')
            print('  2. 或者修改配置文件中的 SSL_CERT_PATH 和 SSL_KEY_PATH')
            print('  3. 运行: python run.py')
            
            return True
        else:
            print(f'\n[✗] 证书生成失败:')
            print(result.stderr)
            return False
            
    except FileNotFoundError:
        print('\n[✗] 未找到 openssl 命令')
        print('请确保已安装 OpenSSL 并添加到系统 PATH')
        print('\nWindows 用户可以:')
        print('  1. 安装 Git for Windows (包含 OpenSSL)')
        print('  2. 或从 https://slproweb.com/products/Win32OpenSSL.html 下载')
        print('  3. 或使用 WSL/Linux 环境')
        return False
    except Exception as e:
        print(f'\n[✗] 发生错误: {e}')
        return False

if __name__ == '__main__':
    success = generate_ssl_certificates()
    sys.exit(0 if success else 1)
