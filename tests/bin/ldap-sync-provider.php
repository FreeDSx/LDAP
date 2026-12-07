<?php

declare(strict_types=1);

use Symfony\Component\Console\Application;
use Tests\Support\FreeDSx\Ldap\LdapSyncProviderCommand;

require __DIR__ . '/../../vendor/autoload.php';

$command = new LdapSyncProviderCommand();
$app = new Application('LDAP test sync provider');
$app->add($command);
$app->setDefaultCommand(
    (string) $command->getName(),
    true,
);
$app->run();
