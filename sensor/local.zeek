redef LogAscii::use_json = T;

@load policy/protocols/conn/known-hosts
@load policy/protocols/conn/mac-logging  # orig_l2_addr untuk kartu new_device
@load policy/protocols/conn/known-services
@load policy/protocols/dns/detect-external-names

redef Log::default_rotation_interval = 1hr;
