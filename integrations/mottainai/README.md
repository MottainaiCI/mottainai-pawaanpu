# MottainaiCI

The executor `pawaanpu` is part of the agent of
[mottainai-server](https://github.com/MottainaiCI/mottainai-server)
(`pkg/tasks/executors/pawaanpu.go`) and uses only the public SDK: a task with
`type: pawaanpu` is executed on a runtime configured on
`<agent.pawaanpu_config_dir>/config.yml`.

The runtime doesn't know MottainaiCI: queues, nodes, artefacts and namespaces
remain of the server and of its agents.
