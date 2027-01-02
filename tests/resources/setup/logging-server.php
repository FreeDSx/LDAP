<?php

declare(strict_types=1);

use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;

return static function (ServerOptions $options): void {
    $options->setOnServerReady(ServerLauncher::announceReady(...));
    $options->setLogger(new StdoutLogger());
};
