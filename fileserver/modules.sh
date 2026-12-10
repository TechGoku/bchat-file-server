 #/bin/sh

 sudo curl -so /etc/apt/trusted.gpg.d/oxen.gpg https://deb.oxen.io/pub.gpg

  echo "deb https://deb.oxen.io $(lsb_release -sc) main" | sudo tee /etc/apt/sources.list.d/oxen.list

  sudo apt install ca-certificates

  sudo apt update

  sudo apt install python3-{coloredlogs,uwsgidecorators,flask,cryptography,nacl,pil,protobuf,openssl,qrencode,better-profanity,sqlalchemy,sqlalchemy-utils} uwsgi-plugin-python3


  sudo apt install python3 python3-flask python3-coloredlogs python3-requests python3-pip

  pip3 install psycopg psycopg_pool  # Or as above, once these enter Debian/Ubuntu
