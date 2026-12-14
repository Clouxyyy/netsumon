redef LogAscii::use_json = T;

@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/known-services
@load policy/protocols/dns/detect-external-names

redef Log::default_rotation_interval = 1hr;
