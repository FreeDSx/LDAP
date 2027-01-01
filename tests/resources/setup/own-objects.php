<?php

declare(strict_types=1);

use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;

final class OwnConfigReloader implements ConfigReloaderInterface
{
    public function reload(ServerOptions $current): ServerOptions
    {
        return $current;
    }
}

return static function (ServerOptions|ProxyOptions $options): void {
    if ($options instanceof ProxyOptions) {
        $options->getServerOptions()->setLogger(new RecordingLogger());

        return;
    }

    $options->setLogger(new RecordingLogger());
    $options->setOnServerReady(static function (): void {});
    $options->setConfigReloader(new OwnConfigReloader());
    $options->setChangeJournalConfig(new ChangeJournalConfig(new CapturingAuditSink()));
    $options->getInitialSettings()->addSchema(
        'own',
        FixedSchemaSource::withAttributeTypes(),
    );
};
