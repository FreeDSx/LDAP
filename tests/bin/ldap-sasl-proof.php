<?php

declare(strict_types=1);

use Symfony\Component\Console\Application;
use Tests\Support\FreeDSx\Ldap\LdapSaslProofCommand;

require __DIR__ . '/../../vendor/autoload.php';

$command = new LdapSaslProofCommand();
$app = new Application('LDAP test SASL proof server');
$app->add($command);
$app->setDefaultCommand(
    (string) $command->getName(),
    true,
);
$app->run();
